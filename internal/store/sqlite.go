package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/8GROPHY/orca/internal/model"
	"github.com/8GROPHY/orca/internal/urlx"
)

// SQLite is the standalone Store. Writes go through one connection because
// SQLite allows a single writer; reads use a small separate pool.
type SQLite struct {
	w, r *sql.DB

	knownOnce sync.Once
	known     *sql.Stmt // see KnownBefore
	knownErr  error
}

var _ Store = (*SQLite)(nil)

// OpenSQLite opens or creates the database file, readable only by its owner.
func OpenSQLite(ctx context.Context, path string) (*SQLite, error) {
	path, err := filepath.Abs(path) // a file: URI has no relative form
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	q := url.Values{"_txlock": {"immediate"}, "_pragma": {
		"busy_timeout(15000)", "journal_mode(WAL)", "synchronous(NORMAL)", "foreign_keys(1)",
	}}
	uriPath := filepath.ToSlash(path)
	if filepath.VolumeName(path) != "" && !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath // file:///C:/dir/orca.db
	}
	dsn := (&url.URL{Scheme: "file", Path: uriPath, RawQuery: q.Encode()}).String()
	s := &SQLite{}
	if s.w, err = sql.Open("sqlite", dsn); err != nil {
		return nil, err
	}
	s.w.SetMaxOpenConns(1)
	if s.r, err = sql.Open("sqlite", dsn); err != nil {
		return nil, errors.Join(err, s.w.Close())
	}
	s.r.SetMaxOpenConns(4)
	if err := s.migrate(ctx); err != nil {
		return nil, errors.Join(fmt.Errorf("open database %s: %w", path, err), s.Close())
	}
	return s, nil
}

// Close closes the database.
func (s *SQLite) Close() error { return errors.Join(s.r.Close(), s.w.Close()) }

func (s *SQLite) migrate(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var v int
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
			return err
		}
		if v > len(migrations) {
			return fmt.Errorf("schema version %d is newer than this ORCA supports (%d)", v, len(migrations))
		}
		for ; v < len(migrations); v++ {
			if _, err := tx.ExecContext(ctx, migrations[v]); err != nil {
				return fmt.Errorf("migrate to schema version %d: %w", v+1, err)
			}
		}
		_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", v))
		return err
	})
}

func (s *SQLite) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		if rb := tx.Rollback(); rb != nil && !errors.Is(rb, sql.ErrTxDone) {
			return errors.Join(err, rb)
		}
		return err
	}
	return tx.Commit()
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func msTime(v int64) time.Time { return time.UnixMilli(v).UTC() }

func nullTime(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return msTime(v.Int64)
}

func timeOrNil(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return ms(t)
}

func mapErr(err error, what string) error {
	var se *sqlite.Error
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("%s: %w", what, ErrNotFound)
	case errors.As(err, &se) && (se.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE || se.Code() == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY):
		return fmt.Errorf("%s: %w", what, ErrExists)
	}
	return err
}

// Programs and scope.

// CreateProgram implements Store.
func (s *SQLite) CreateProgram(ctx context.Context, name string) (model.Program, error) {
	p := model.Program{Name: name, CreatedAt: msTime(ms(time.Now()))}
	res, err := s.w.ExecContext(ctx, "INSERT INTO programs(name, created_at) VALUES(?,?)", name, ms(p.CreatedAt))
	if err != nil {
		return p, mapErr(err, "program "+name)
	}
	p.ID, err = res.LastInsertId()
	return p, err
}

const programCols = "id, name, scope_revision, created_at"

func scanProgram(sc interface{ Scan(...any) error }) (p model.Program, err error) {
	var at int64
	err = sc.Scan(&p.ID, &p.Name, &p.Revision, &at)
	p.CreatedAt = msTime(at)
	return p, err
}

// Program implements Store.
func (s *SQLite) Program(ctx context.Context, name string) (model.Program, error) {
	p, err := scanProgram(s.r.QueryRowContext(ctx, "SELECT "+programCols+" FROM programs WHERE name=?", name))
	return p, mapErr(err, "program "+name)
}

// Programs implements Store.
func (s *SQLite) Programs(ctx context.Context) ([]model.Program, error) {
	return collect(ctx, s.r, "SELECT "+programCols+" FROM programs ORDER BY name", scanProgram)
}

// SetScope implements Store.
func (s *SQLite) SetScope(ctx context.Context, programID int64, rules []model.ScopeRule) (int, error) {
	rules = canonicalRules(rules)
	var rev int
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, "SELECT scope_revision FROM programs WHERE id=?", programID).Scan(&rev); err != nil {
			return mapErr(err, "program")
		}
		if rev > 0 {
			cur, err := readRules(ctx, tx, programID, rev)
			if err != nil {
				return err
			}
			if slices.Equal(cur, rules) {
				return nil
			}
		}
		rev++
		if _, err := tx.ExecContext(ctx, "INSERT INTO scope_revisions VALUES(?,?,?)", programID, rev, ms(time.Now())); err != nil {
			return err
		}
		for _, r := range rules {
			if _, err := tx.ExecContext(ctx, "INSERT INTO scope_rules VALUES(?,?,?,?)", programID, rev, r.Pattern, r.Exclude); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, "UPDATE programs SET scope_revision=? WHERE id=?", rev, programID)
		return err
	})
	return rev, err
}

func canonicalRules(rules []model.ScopeRule) []model.ScopeRule {
	out := slices.Clone(rules)
	slices.SortFunc(out, func(a, b model.ScopeRule) int {
		if a.Exclude != b.Exclude {
			if b.Exclude {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Pattern, b.Pattern)
	})
	return slices.Compact(out)
}

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func collect[T any](ctx context.Context, q querier, query string, scan func(interface{ Scan(...any) error }) (T, error), args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func readRules(ctx context.Context, q querier, programID int64, rev int) ([]model.ScopeRule, error) {
	return collect(ctx, q, "SELECT pattern, exclude FROM scope_rules WHERE program_id=? AND revision=? ORDER BY exclude, pattern",
		func(sc interface{ Scan(...any) error }) (r model.ScopeRule, err error) {
			err = sc.Scan(&r.Pattern, &r.Exclude)
			return r, err
		}, programID, rev)
}

// Scope implements Store.
func (s *SQLite) Scope(ctx context.Context, programID int64, revision int) (model.ScopeRevision, error) {
	out := model.ScopeRevision{Revision: revision}
	if revision == 0 {
		if err := s.r.QueryRowContext(ctx, "SELECT scope_revision FROM programs WHERE id=?", programID).Scan(&out.Revision); err != nil {
			return out, mapErr(err, "program")
		}
		if out.Revision == 0 {
			return out, nil // no rules yet: nothing is in scope
		}
	}
	var at int64
	err := s.r.QueryRowContext(ctx, "SELECT created_at FROM scope_revisions WHERE program_id=? AND revision=?", programID, out.Revision).Scan(&at)
	if err != nil {
		return out, mapErr(err, fmt.Sprintf("scope revision %d", out.Revision))
	}
	out.CreatedAt = msTime(at)
	out.Rules, err = readRules(ctx, s.r, programID, out.Revision)
	return out, err
}

// ScopeRevisions implements Store.
func (s *SQLite) ScopeRevisions(ctx context.Context, programID int64) ([]model.ScopeRevision, error) {
	revs, err := collect(ctx, s.r, "SELECT revision, created_at FROM scope_revisions WHERE program_id=? ORDER BY revision",
		func(sc interface{ Scan(...any) error }) (r model.ScopeRevision, err error) {
			var at int64
			err = sc.Scan(&r.Revision, &at)
			r.CreatedAt = msTime(at)
			return r, err
		}, programID)
	for i := range revs {
		if err == nil {
			revs[i].Rules, err = readRules(ctx, s.r, programID, revs[i].Revision)
		}
	}
	return revs, err
}

// Ingestion.

// Ingest implements Store. Merges use min, max and set union, so the result
// does not depend on batch order or repetition.
func (s *SQLite) Ingest(ctx context.Context, jobSeq, programID int64, b model.Batch) error {
	if b.Len() == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error { return ingest(ctx, tx, jobSeq, programID, b) })
}

// span is a period in milliseconds.
type span struct {
	first, last int64
	ok          bool
}

func (s span) add(t int64) span {
	if !s.ok {
		return span{t, t, true}
	}
	return span{min(s.first, t), max(s.last, t), true}
}

func ingest(ctx context.Context, tx *sql.Tx, jobSeq, programID int64, b model.Batch) (err error) {
	prep := func(q string) *sql.Stmt {
		if err != nil {
			return nil
		}
		var st *sql.Stmt
		st, err = tx.PrepareContext(ctx, q)
		return st
	}
	putURL := prep(`INSERT INTO urls(program_id, normalized, host, registered_domain, first_seen, last_seen) VALUES(?,?,?,?,?,?)
		ON CONFLICT(program_id, normalized) DO UPDATE SET first_seen=min(first_seen, excluded.first_seen), last_seen=max(last_seen, excluded.last_seen)
		RETURNING id`)
	putAsset := prep(`INSERT INTO assets VALUES(?,?,?,?,?)
		ON CONFLICT DO UPDATE SET first_seen=min(first_seen, excluded.first_seen), last_seen=max(last_seen, excluded.last_seen)`)
	putDisc := prep(`INSERT INTO discoveries VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT DO UPDATE SET cross_host=max(cross_host, excluded.cross_host), first_seen=min(first_seen, excluded.first_seen), last_seen=max(last_seen, excluded.last_seen),
		parent=CASE WHEN parent='' THEN excluded.parent WHEN excluded.parent='' THEN parent ELSE min(parent, excluded.parent) END`)
	putObs := prep(`INSERT INTO observations(job, url_id, method, status, content_type) VALUES(?,?,?,?,?)
		ON CONFLICT DO UPDATE SET content_type=max(content_type, excluded.content_type)`)
	putRej := prep(`INSERT INTO out_of_scope VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET reason=min(reason, excluded.reason)`)
	putSurface := prep(`INSERT INTO surface VALUES(?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET detail=max(detail, excluded.detail)`)
	setContent := prep(`UPDATE observations SET content=max(content, ?5), size=max(size, ?6), hash=max(hash, ?7), title=max(title, ?8)
		WHERE job=?1 AND url_id=?2 AND method=?3 AND status=?4`)
	putMatch := prep(`INSERT INTO content_matches(job, url_id, rule, evidence, file, line, count) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT DO UPDATE SET file=min(file, excluded.file), count=max(count, excluded.count),
		line=CASE WHEN file=excluded.file THEN min(line, excluded.line) WHEN file<excluded.file THEN line ELSE excluded.line END`)
	putRoute := prep(`INSERT INTO routes(job, url_id, source, method, target, host, params, file, line) VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT DO UPDATE SET file=min(file, excluded.file),
		line=CASE WHEN file=excluded.file THEN min(line, excluded.line) WHEN file<excluded.file THEN line ELSE excluded.line END,
		params=(SELECT json_group_array(value) FROM (SELECT value FROM json_each(params) UNION SELECT value FROM json_each(excluded.params) ORDER BY 1))`)
	if err != nil {
		return err
	}
	// Every URL and host is written once per batch, with the first and the last
	// time that the batch saw it.
	urls, hosts := map[string]span{}, map[string]span{}
	for _, d := range b.Discoveries {
		urls[d.URL.Normalized] = urls[d.URL.Normalized].add(ms(d.Seen))
		hosts[d.URL.Host] = hosts[d.URL.Host].add(ms(d.Seen))
	}
	ids := make(map[string]int64, len(urls))
	urlID := func(u urlx.URL, seen int64) (int64, error) {
		if id, ok := ids[u.Normalized]; ok {
			return id, nil
		}
		s, ok := urls[u.Normalized]
		if !ok {
			s = s.add(seen)
		}
		var id int64
		err := putURL.QueryRowContext(ctx, programID, u.Normalized, u.Host, urlx.RegisteredDomain(u.Host), s.first, s.last).Scan(&id)
		ids[u.Normalized] = id
		return id, err
	}
	for host, s := range hosts {
		if _, err := putAsset.ExecContext(ctx, programID, host, urlx.RegisteredDomain(host), s.first, s.last); err != nil {
			return err
		}
	}
	for _, d := range b.Discoveries {
		seen := ms(d.Seen)
		id, err := urlID(d.URL, seen)
		if err != nil {
			return err
		}
		if _, err := putDisc.ExecContext(ctx, jobSeq, id, d.Tool, d.Source, d.URL.Original, d.Parent, seen, seen, d.CrossHost); err != nil {
			return err
		}
	}
	now := ms(time.Now())
	for _, o := range b.Observations {
		id, err := urlID(o.URL, now)
		if err != nil {
			return err
		}
		if _, err := putObs.ExecContext(ctx, jobSeq, id, o.Method, o.Status, o.ContentType); err != nil {
			return err
		}
	}
	for _, c := range b.Contents {
		id, err := urlID(c.URL, now)
		if err != nil {
			return err
		}
		if _, err := setContent.ExecContext(ctx, jobSeq, id, c.Method, c.Status, int(c.State), c.Size, c.Hash, c.Title); err != nil {
			return err
		}
		for _, m := range c.Matches {
			if _, err := putMatch.ExecContext(ctx, jobSeq, id, m.Rule, m.Evidence, m.File, m.Line, m.Count); err != nil {
				return err
			}
		}
		for _, r := range c.Routes {
			params, err := json.Marshal(append([]string{}, r.Params...))
			if err != nil {
				return err
			}
			if _, err := putRoute.ExecContext(ctx, jobSeq, id, r.Source, r.Method, r.Target, r.Host, string(params), r.File, r.Line); err != nil {
				return err
			}
		}
	}
	for _, a := range b.Assets {
		if _, err := putSurface.ExecContext(ctx, jobSeq, a.Host, a.Address, a.Port, a.Source, a.Detail, a.InScope, a.Reason); err != nil {
			return err
		}
	}
	for _, r := range b.Rejected {
		if _, err := putRej.ExecContext(ctx, jobSeq, r.URL, r.Tool, r.Reason); err != nil {
			return err
		}
	}
	return nil
}

// CandidateHosts implements Store.
func (s *SQLite) CandidateHosts(ctx context.Context, jobSeq int64, activeTools []string) ([]string, error) {
	tools, err := json.Marshal(activeTools)
	if err != nil {
		return nil, err
	}
	return collect(ctx, s.r, `WITH known AS (
			SELECT u.host, d.tool, d.source FROM discoveries d JOIN urls u ON u.id=d.url_id WHERE d.job=?1
			UNION SELECT host, 'osint', source FROM surface WHERE job=?1 AND in_scope)
		SELECT host FROM known k WHERE NOT EXISTS (SELECT 1 FROM targets t WHERE t.job=?1 AND t.host=k.host)
		GROUP BY host
		ORDER BY max(tool IN (SELECT value FROM json_each(?2))) DESC, count(DISTINCT tool) DESC,
			count(DISTINCT CASE WHEN tool='osint' THEN source END) DESC, host`,
		func(sc interface{ Scan(...any) error }) (h string, err error) { err = sc.Scan(&h); return h, err },
		jobSeq, string(tools))
}

// CandidateURLs implements Store.
func (s *SQLite) CandidateURLs(ctx context.Context, jobSeq int64) ([]string, error) {
	return collect(ctx, s.r, `WITH linked AS (
			SELECT DISTINCT u.id, u.normalized, u.endpoint, u.host FROM discoveries d JOIN urls u ON u.id=d.url_id
			WHERE d.job=?1 AND d.cross_host=1),
		ranked AS (SELECT *, row_number() OVER (PARTITION BY endpoint ORDER BY normalized) AS n FROM linked)
		SELECT normalized FROM ranked r WHERE n<=?2
			AND NOT EXISTS (SELECT 1 FROM observations o WHERE o.job=?1 AND o.url_id=r.id)
			AND EXISTS (SELECT 1 FROM targets t WHERE t.job=?1 AND t.host=r.host AND t.accepted)
			AND normalized NOT IN (SELECT seed FROM tasks WHERE job=?1)
			AND normalized NOT IN (SELECT j.value FROM tasks t, json_each(t.urls) j WHERE t.job=?1)
		ORDER BY host, normalized`,
		func(sc interface{ Scan(...any) error }) (u string, err error) { err = sc.Scan(&u); return u, err },
		jobSeq, maxVariantsPerEndpoint)
}

// maxVariantsPerEndpoint keeps one endpoint with many parameter values from
// using up the follow-up limit. All variants stay recorded.
const maxVariantsPerEndpoint = 5

// CountFollowed implements Store.
func (s *SQLite) CountFollowed(ctx context.Context, jobSeq int64, purpose string) (n int, err error) {
	err = s.r.QueryRowContext(ctx, "SELECT count(DISTINCT j.value) FROM tasks t, json_each(t.urls) j WHERE t.job=? AND t.purpose=?", jobSeq, purpose).Scan(&n)
	return n, err
}

// UnopenedURLs implements Store.
func (s *SQLite) UnopenedURLs(ctx context.Context, jobSeq int64, source string) ([]string, error) {
	return collect(ctx, s.r, `WITH found AS (
			SELECT DISTINCT u.normalized, u.endpoint, u.host FROM discoveries d JOIN urls u ON u.id=d.url_id
			WHERE d.job=?1 AND (?2='' OR d.source=?2)),
		ranked AS (SELECT *, row_number() OVER (PARTITION BY endpoint ORDER BY normalized) AS n FROM found)
		SELECT normalized FROM ranked r WHERE n=1
			AND endpoint NOT IN (SELECT x.endpoint FROM observations o JOIN urls x ON x.id=o.url_id WHERE o.job=?1)
			AND endpoint NOT IN (SELECT target FROM routes WHERE job=?1 GROUP BY target HAVING min(method NOT IN ('','GET','HEAD')))
			AND endpoint NOT IN (SELECT x.endpoint FROM discoveries d JOIN urls x ON x.id=d.url_id WHERE d.job=?1 GROUP BY x.endpoint HAVING min(d.source='`+model.SourceWrite+`'))
			AND EXISTS (SELECT 1 FROM targets t WHERE t.job=?1 AND t.host=r.host AND t.accepted)
			AND normalized NOT IN (SELECT seed FROM tasks WHERE job=?1)
			AND normalized NOT IN (SELECT j.value FROM tasks t, json_each(t.urls) j WHERE t.job=?1)
		ORDER BY host, normalized`,
		func(sc interface{ Scan(...any) error }) (u string, err error) { err = sc.Scan(&u); return u, err },
		jobSeq, source)
}

// Routes implements Store.
func (s *SQLite) Routes(ctx context.Context, jobSeq int64, f Filter) ([]model.Route, error) {
	return collect(ctx, s.r, `SELECT r.method, r.target, r.host, r.params, r.source, r.file, r.line, u.normalized
		FROM routes r JOIN urls u ON u.id=r.url_id
		WHERE r.job=?1 AND (?2='' OR u.registered_domain=?2) AND (?3='' OR u.host=?3 OR r.host=?3)
		ORDER BY r.host='', r.host, r.target, r.method, r.source, u.normalized`,
		func(sc interface{ Scan(...any) error }) (r model.Route, err error) {
			var params string
			if err := sc.Scan(&r.Method, &r.Target, &r.Host, &params, &r.Source, &r.File, &r.Line, &r.Page); err != nil {
				return r, err
			}
			return r, json.Unmarshal([]byte(params), &r.Params)
		}, jobSeq, f.Domain, f.Host)
}

// EachAsset implements Store.
func (s *SQLite) EachAsset(ctx context.Context, jobSeq int64, f Filter, fn func(model.Asset) error) error {
	rows, err := s.r.QueryContext(ctx, `SELECT host, address, port, detail, source, in_scope, reason FROM surface
		WHERE job=?1 AND (?2='' OR host=?2) ORDER BY host, address, port, source`, jobSeq, f.Host)
	if err != nil {
		return err
	}
	defer rows.Close()
	var cur *model.Asset
	var details []string
	flush := func() error {
		if cur == nil || !f.Selects(cur.Host) {
			return nil
		}
		slices.Sort(details)
		cur.Detail = strings.Join(slices.Compact(details), "; ")
		return fn(*cur)
	}
	for rows.Next() {
		var a model.Asset
		if err := rows.Scan(&a.Host, &a.Address, &a.Port, &a.Detail, &a.Source, &a.InScope, &a.Reason); err != nil {
			return err
		}
		if cur == nil || cur.Host != a.Host || cur.Address != a.Address || cur.Port != a.Port {
			if err := flush(); err != nil {
				return err
			}
			cur, details = &a, nil
		}
		cur.Sources = append(cur.Sources, a.Source)
		if a.Detail != "" {
			details = append(details, a.Detail)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return flush()
}

// minCommon is how many endpoints of a host must give the same answer before
// it says nothing about any of them.
const minCommon = 5

// CommonAnswers implements Store.
func (s *SQLite) CommonAnswers(ctx context.Context, jobSeq int64) ([]model.CommonAnswer, error) {
	return collect(ctx, s.r, `SELECT u.host, o.hash, count(DISTINCT u.endpoint) AS n
		FROM observations o JOIN urls u ON u.id=o.url_id
		WHERE o.job=?1 AND o.hash<>'' AND o.status BETWEEN 200 AND 299
		GROUP BY u.host, o.hash HAVING n>=?2 ORDER BY u.host, o.hash`,
		func(sc interface{ Scan(...any) error }) (c model.CommonAnswer, err error) {
			err = sc.Scan(&c.Host, &c.Hash, &c.Endpoints)
			return c, err
		}, jobSeq, minCommon)
}

// KnownBefore implements Store.
func (s *SQLite) KnownBefore(ctx context.Context, programID int64, endpoint string, t time.Time) (known bool, err error) {
	// The variants of an endpoint follow it directly: '@' comes after '?'.
	s.knownOnce.Do(func() { // a run asks this for thousands of endpoints
		s.known, s.knownErr = s.r.PrepareContext(context.WithoutCancel(ctx), `SELECT EXISTS (SELECT 1 FROM urls WHERE program_id=?1 AND normalized=?2 AND first_seen<?3)
			OR EXISTS (SELECT 1 FROM urls WHERE program_id=?1 AND normalized>=?2||'?' AND normalized<?2||'@' AND first_seen<?3)`)
	})
	if s.knownErr != nil {
		return false, s.knownErr
	}
	err = s.known.QueryRowContext(ctx, programID, endpoint, ms(t)).Scan(&known)
	return known, err
}

// observedColumn selects the responses of d.url_id in d.job as JSON.
const observedColumn = `(SELECT json_group_array(json_object('method', method, 'status', status, 'content_type', content_type, 'content', content, 'size', size, 'hash', hash, 'title', title))
	FROM (SELECT * FROM observations o WHERE o.job=d.job AND o.url_id=d.url_id ORDER BY method, status))`

func readObserved(text string) ([]model.ObservedResponse, error) {
	var rows []struct {
		model.ObservedResponse
		Content model.ContentState `json:"content"`
	}
	err := json.Unmarshal([]byte(text), &rows)
	out := make([]model.ObservedResponse, len(rows))
	for i, r := range rows {
		out[i] = r.ObservedResponse
		out[i].Content = r.Content
	}
	return out, err
}

// ContentMatches implements Store.
func (s *SQLite) ContentMatches(ctx context.Context, jobSeq int64, f Filter) ([]model.PageMatches, error) {
	return collect(ctx, s.r, `SELECT u.normalized, u.registered_domain, `+observedColumn+`,
			json_group_array(json_object('rule', d.rule, 'evidence', d.evidence, 'file', d.file, 'line', d.line, 'count', d.count))
		FROM content_matches d JOIN urls u ON u.id=d.url_id
		WHERE d.job=?1 AND (?2='' OR u.registered_domain=?2) AND (?3='' OR u.host=?3)
		GROUP BY d.url_id
		ORDER BY u.registered_domain, u.host, u.endpoint, u.normalized`,
		func(sc interface{ Scan(...any) error }) (p model.PageMatches, err error) {
			var normalized, observed, matches string
			if err := sc.Scan(&normalized, &p.RegisteredDomain, &observed, &matches); err != nil {
				return p, err
			}
			if p.URL, err = urlx.Parse(normalized); err != nil {
				return p, fmt.Errorf("stored URL %q is corrupt: %w", urlx.Redact(normalized), err)
			}
			if p.Observed, err = readObserved(observed); err != nil {
				return p, err
			}
			err = json.Unmarshal([]byte(matches), &p.Matches)
			slices.SortFunc(p.Matches, func(a, b model.ContentMatch) int {
				return cmp.Or(strings.Compare(a.Rule, b.Rule), strings.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), strings.Compare(a.Evidence, b.Evidence))
			})
			return p, err
		}, jobSeq, f.Domain, f.Host)
}

// EachURL implements Store.
func (s *SQLite) EachURL(ctx context.Context, jobSeq int64, f Filter, fn func(model.URLRecord) error) error {
	where, args := "", []any{jobSeq}
	if f.Domain != "" {
		where, args = where+" AND u.registered_domain=?", append(args, f.Domain)
	}
	if f.Host != "" {
		where, args = where+" AND u.host=?", append(args, f.Host)
	}
	rows, err := s.r.QueryContext(ctx, `SELECT u.id, u.normalized, u.registered_domain, u.first_seen, d.tool, d.source, d.original, d.parent, d.first_seen, d.last_seen,
		`+observedColumn+`
		FROM discoveries d JOIN urls u ON u.id=d.url_id
		WHERE d.job=?`+where+`
		ORDER BY u.registered_domain, u.host, u.endpoint, u.normalized, d.tool, d.source, d.original`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var cur model.URLRecord
	curID := int64(-1)
	emit := func() error {
		if curID < 0 {
			return nil
		}
		return fn(cur)
	}
	for rows.Next() {
		var id, known, first, last int64
		var normalized, domain, observed string
		var p model.Provenance
		if err := rows.Scan(&id, &normalized, &domain, &known, &p.Tool, &p.Source, &p.Original, &p.Parent, &first, &last, &observed); err != nil {
			return err
		}
		if id != curID {
			if err := emit(); err != nil {
				return err
			}
			u, err := urlx.Parse(normalized)
			if err != nil {
				return fmt.Errorf("stored URL %d is corrupt: %w", id, err)
			}
			curID = id
			cur = model.URLRecord{URL: u, RegisteredDomain: domain, FirstSeen: msTime(first), LastSeen: msTime(last), KnownSince: msTime(known)}
			if cur.Observed, err = readObserved(observed); err != nil {
				return err
			}
		}
		if t := msTime(first); t.Before(cur.FirstSeen) {
			cur.FirstSeen = t
		}
		if t := msTime(last); t.After(cur.LastSeen) {
			cur.LastSeen = t
		}
		if n := len(cur.Tools); n == 0 || cur.Tools[n-1] != p.Tool {
			cur.Tools = append(cur.Tools, p.Tool)
		}
		cur.Provenance = append(cur.Provenance, p)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return emit()
}

// EachRejected implements Store.
func (s *SQLite) EachRejected(ctx context.Context, jobSeq int64, fn func(model.Rejected) error) error {
	rows, err := s.r.QueryContext(ctx, "SELECT url, tool, reason FROM out_of_scope WHERE job=? ORDER BY url, tool", jobSeq)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r model.Rejected
		if err := rows.Scan(&r.URL, &r.Tool, &r.Reason); err != nil {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Audit implements Store.
func (s *SQLite) Audit(ctx context.Context, jobID, event, detail string) error {
	_, err := s.w.ExecContext(ctx, "INSERT INTO audit(at, job, event, detail) VALUES(?,?,?,?)", ms(time.Now()), jobID, event, detail)
	return err
}

// AuditEvents implements Store.
func (s *SQLite) AuditEvents(ctx context.Context, jobID string, limit int) ([]model.AuditEvent, error) {
	return collect(ctx, s.r, "SELECT at, job, event, detail FROM audit WHERE ?1='' OR job=?1 ORDER BY id DESC LIMIT ?2",
		func(sc interface{ Scan(...any) error }) (e model.AuditEvent, err error) {
			var at int64
			err = sc.Scan(&at, &e.Run, &e.Event, &e.Detail)
			e.At = time.UnixMilli(at).UTC()
			return e, err
		}, jobID, limit)
}
