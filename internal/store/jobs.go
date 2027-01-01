package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/8GROPHY/orca/internal/model"
)

// CreateJob implements Store.
func (s *SQLite) CreateJob(ctx context.Context, job *model.Job, targets []model.Target, tasks []model.Task, seeds model.Batch) error {
	output, err := json.Marshal(job.Output)
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO jobs(id, program_id, scope_revision, state, profile, settings, output, created_at) VALUES(?,?,?,?,?,?,?,?)`,
			job.ID, job.ProgramID, job.ScopeRevision, string(job.State), job.Profile, string(job.Settings), string(output), ms(job.CreatedAt))
		if err != nil {
			return mapErr(err, "job "+job.ID)
		}
		if job.Seq, err = res.LastInsertId(); err != nil {
			return err
		}
		if err := addTasks(ctx, tx, job.Seq, targets, tasks); err != nil {
			return err
		}
		return ingest(ctx, tx, job.Seq, job.ProgramID, seeds)
	})
}

// SetOutput implements Store.
func (s *SQLite) SetOutput(ctx context.Context, jobSeq int64, out model.JobOutput) error {
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	res, err := s.w.ExecContext(ctx, "UPDATE jobs SET output=? WHERE seq=?", string(b), jobSeq)
	return requireRow(res, err, ErrNotFound)
}

// AddTasks implements Store.
func (s *SQLite) AddTasks(ctx context.Context, jobSeq int64, targets []model.Target, tasks []model.Task) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return addTasks(ctx, tx, jobSeq, targets, tasks) })
}

func addTasks(ctx context.Context, tx *sql.Tx, jobSeq int64, targets []model.Target, tasks []model.Task) error {
	for _, t := range targets {
		if _, err := tx.ExecContext(ctx, `INSERT INTO targets(job, original, kind, value, host, accepted, reason) VALUES(?,?,?,?,?,?,?) ON CONFLICT DO NOTHING`,
			jobSeq, t.Original, t.Kind, t.Value, t.Host, t.Accepted, t.Reason); err != nil {
			return err
		}
	}
	for _, t := range tasks {
		urls, err := json.Marshal(append([]string{}, t.URLs...))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO tasks(job, tool, seed, state, urls, purpose) VALUES(?,?,?,?,?,?) ON CONFLICT DO NOTHING`,
			jobSeq, t.Tool, t.Seed, string(model.TaskQueued), string(urls), t.Purpose); err != nil {
			return err
		}
	}
	return nil
}

const jobQuery = `SELECT j.seq, j.id, j.program_id, p.name, j.scope_revision, j.state, j.profile, j.settings, j.output,
	j.created_at, j.started_at, j.finished_at, j.lease_until, j.error FROM jobs j JOIN programs p ON p.id=j.program_id `

func scanJob(sc interface{ Scan(...any) error }) (j model.Job, err error) {
	var created int64
	var started, finished, lease sql.NullInt64
	var settings, output string
	if err = sc.Scan(&j.Seq, &j.ID, &j.ProgramID, &j.Program, &j.ScopeRevision, &j.State, &j.Profile, &settings, &output,
		&created, &started, &finished, &lease, &j.Error); err != nil {
		return j, err
	}
	j.Settings = []byte(settings)
	j.CreatedAt, j.StartedAt, j.FinishedAt, j.LeaseUntil = msTime(created), nullTime(started), nullTime(finished), nullTime(lease)
	if j.State == model.JobRunning && j.LeaseUntil.Before(time.Now()) {
		j.State = model.JobPaused // its process ended without saying so
	}
	return j, json.Unmarshal([]byte(output), &j.Output)
}

// Job implements Store.
func (s *SQLite) Job(ctx context.Context, id string) (model.Job, error) {
	j, err := scanJob(s.r.QueryRowContext(ctx, jobQuery+"WHERE j.id=?", id))
	return j, mapErr(err, "run "+id)
}

// Jobs implements Store.
func (s *SQLite) Jobs(ctx context.Context, program string, limit int) ([]model.Job, error) {
	return collect(ctx, s.r, jobQuery+"WHERE ?1='' OR p.name=?1 ORDER BY j.seq DESC LIMIT ?2", scanJob, program, limit)
}

// Targets implements Store.
func (s *SQLite) Targets(ctx context.Context, jobSeq int64) ([]model.Target, error) {
	return collect(ctx, s.r, "SELECT original, kind, value, host, accepted, reason FROM targets WHERE job=? ORDER BY kind, value, original",
		func(sc interface{ Scan(...any) error }) (t model.Target, err error) {
			err = sc.Scan(&t.Original, &t.Kind, &t.Value, &t.Host, &t.Accepted, &t.Reason)
			return t, err
		}, jobSeq)
}

const taskCols = "id, job, tool, seed, state, attempts, started_at, finished_at, stats, error, urls, purpose"

func scanTask(sc interface{ Scan(...any) error }) (t model.Task, err error) {
	var started, finished sql.NullInt64
	var stats, urls string
	if err = sc.Scan(&t.ID, &t.JobSeq, &t.Tool, &t.Seed, &t.State, &t.Attempts, &started, &finished, &stats, &t.Error, &urls, &t.Purpose); err != nil {
		return t, err
	}
	t.StartedAt, t.FinishedAt = nullTime(started), nullTime(finished)
	return t, errors.Join(json.Unmarshal([]byte(stats), &t.Stats), json.Unmarshal([]byte(urls), &t.URLs))
}

// Tasks implements Store.
func (s *SQLite) Tasks(ctx context.Context, jobSeq int64) ([]model.Task, error) {
	return collect(ctx, s.r, "SELECT "+taskCols+" FROM tasks WHERE job=? ORDER BY tool, seed", scanTask, jobSeq)
}

// AcquireJob implements Store.
func (s *SQLite) AcquireJob(ctx context.Context, jobSeq int64, owner string, ttl time.Duration) error {
	now := time.Now()
	res, err := s.w.ExecContext(ctx, `UPDATE jobs SET state=?, owner=?, lease_until=?, started_at=coalesce(started_at, ?), finished_at=NULL,
		cancel_requested=0, error='' WHERE seq=? AND (lease_until IS NULL OR lease_until < ?)`,
		string(model.JobRunning), owner, ms(now.Add(ttl)), ms(now), jobSeq, ms(now))
	return requireRow(res, err, ErrBusy)
}

// RenewJob implements Store.
func (s *SQLite) RenewJob(ctx context.Context, jobSeq int64, owner string, ttl time.Duration) (bool, error) {
	var cancel bool
	err := s.w.QueryRowContext(ctx, "UPDATE jobs SET lease_until=? WHERE seq=? AND owner=? RETURNING cancel_requested",
		ms(time.Now().Add(ttl)), jobSeq, owner).Scan(&cancel)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrLease
	}
	return cancel, err
}

// FinishJob implements Store.
func (s *SQLite) FinishJob(ctx context.Context, jobSeq int64, owner string, state model.JobState, errText string) error {
	var finished any
	if state.Finished() {
		finished = ms(time.Now())
	}
	res, err := s.w.ExecContext(ctx, "UPDATE jobs SET state=?, finished_at=?, error=?, owner=NULL, lease_until=NULL WHERE seq=? AND owner=?",
		string(state), finished, errText, jobSeq, owner)
	return requireRow(res, err, ErrLease)
}

func requireRow(res sql.Result, err, none error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return none
	}
	return err
}

// CancelJob implements Store.
func (s *SQLite) CancelJob(ctx context.Context, jobSeq int64) (model.JobState, error) {
	var state model.JobState
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var lease sql.NullInt64
		if err := tx.QueryRowContext(ctx, "SELECT state, lease_until FROM jobs WHERE seq=?", jobSeq).Scan(&state, &lease); err != nil {
			return mapErr(err, "job")
		}
		if state.Finished() {
			return nil
		}
		now := ms(time.Now())
		if lease.Valid && lease.Int64 >= now {
			_, err := tx.ExecContext(ctx, "UPDATE jobs SET cancel_requested=1 WHERE seq=?", jobSeq)
			return err
		}
		state = model.JobCancelled
		if _, err := tx.ExecContext(ctx, "UPDATE jobs SET state=?, finished_at=?, owner=NULL, lease_until=NULL WHERE seq=?", string(state), now, jobSeq); err != nil {
			return err
		}
		return cancelTasks(ctx, tx, jobSeq)
	})
	return state, err
}

// DeleteJob implements Store.
func (s *SQLite) DeleteJob(ctx context.Context, jobSeq int64) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var lease sql.NullInt64
		if err := tx.QueryRowContext(ctx, "SELECT lease_until FROM jobs WHERE seq=?", jobSeq).Scan(&lease); err != nil {
			return mapErr(err, "job")
		}
		if lease.Valid && lease.Int64 >= ms(time.Now()) {
			return ErrBusy
		}
		for _, table := range []string{"content_matches", "routes", "observations", "discoveries", "out_of_scope", "surface", "tasks", "targets"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE job=?", jobSeq); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM jobs WHERE seq=?", jobSeq)
		return err
	})
}

// CancelTasks implements Store.
func (s *SQLite) CancelTasks(ctx context.Context, jobSeq int64) error {
	return cancelTasks(ctx, s.w, jobSeq)
}

func cancelTasks(ctx context.Context, x interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, jobSeq int64) error {
	_, err := x.ExecContext(ctx, "UPDATE tasks SET state='cancelled' WHERE job=? AND state IN ('queued','running','retrying')", jobSeq)
	return err
}

// RequeueTasks implements Store.
func (s *SQLite) RequeueTasks(ctx context.Context, jobSeq int64, failed bool) (int64, error) {
	res, err := s.w.ExecContext(ctx, `UPDATE tasks SET state='queued', not_before=0, attempts=CASE state WHEN 'failed' THEN 0 WHEN 'skipped' THEN 0 WHEN 'running' THEN max(attempts-1,0) ELSE attempts END
		WHERE job=? AND (state IN ('running','retrying') OR (? AND state IN ('failed','skipped')))`, jobSeq, failed)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ClaimTask implements Store.
func (s *SQLite) ClaimTask(ctx context.Context, jobSeq int64, tools ...string) (*model.Task, time.Duration, error) {
	now := ms(time.Now())
	list, err := json.Marshal(append([]string{}, tools...))
	if err != nil {
		return nil, 0, err
	}
	const match = " AND (?3='[]' OR tool IN (SELECT value FROM json_each(?3)))"
	t, err := scanTask(s.w.QueryRowContext(ctx, `UPDATE tasks SET state='running', attempts=attempts+1, started_at=?1, finished_at=NULL, error=''
		WHERE id=(SELECT id FROM tasks WHERE job=?2 AND state IN ('queued','retrying') AND not_before<=?1`+match+` ORDER BY not_before, id LIMIT 1)
		RETURNING `+taskCols, now, jobSeq, string(list)))
	if err == nil {
		return &t, 0, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, 0, err
	}
	var next sql.NullInt64
	if err := s.w.QueryRowContext(ctx, "SELECT min(not_before) FROM tasks WHERE job=?2 AND ?1=?1 AND state IN ('queued','retrying')"+match, now, jobSeq, string(list)).Scan(&next); err != nil {
		return nil, 0, err
	}
	if !next.Valid {
		return nil, 0, nil
	}
	return nil, max(time.Duration(next.Int64-now)*time.Millisecond, time.Millisecond), nil
}

// FinishTask implements Store.
func (s *SQLite) FinishTask(ctx context.Context, t model.Task, notBefore time.Time) error {
	stats, err := json.Marshal(t.Stats)
	if err != nil {
		return err
	}
	nb := int64(0)
	if !notBefore.IsZero() {
		nb = ms(notBefore)
	}
	_, err = s.w.ExecContext(ctx, "UPDATE tasks SET state=?, not_before=?, finished_at=?, stats=?, error=?, attempts=? WHERE id=? AND state='running'",
		string(t.State), nb, timeOrNil(t.FinishedAt), string(stats), t.Error, t.Attempts, t.ID)
	return err
}

// URLsByHost implements Store.
func (s *SQLite) URLsByHost(ctx context.Context, jobSeq int64) (map[string]int64, error) {
	type count struct {
		host string
		n    int64
	}
	counts, err := collect(ctx, s.r, "SELECT u.host, count(DISTINCT u.id) FROM discoveries d JOIN urls u ON u.id=d.url_id WHERE d.job=? GROUP BY u.host",
		func(sc interface{ Scan(...any) error }) (c count, err error) {
			err = sc.Scan(&c.host, &c.n)
			return c, err
		}, jobSeq)
	out := make(map[string]int64, len(counts))
	for _, c := range counts {
		out[c.host] = c.n
	}
	return out, err
}

// CountExpanded implements Store.
func (s *SQLite) CountExpanded(ctx context.Context, jobSeq int64) (n int, err error) {
	err = s.r.QueryRowContext(ctx, "SELECT count(*) FROM targets WHERE job=? AND kind='discovered' AND accepted", jobSeq).Scan(&n)
	return n, err
}

// Stats implements Store.
func (s *SQLite) Stats(ctx context.Context, jobSeq int64) (model.JobStats, error) {
	st := model.JobStats{URLsByTool: map[string]int64{}, Blocked: map[string]int{}, TasksByState: map[string]int64{}}
	err := s.r.QueryRowContext(ctx, `WITH x AS (SELECT url_id, count(*) events, count(DISTINCT CASE WHEN tool NOT IN ('input','orca') THEN tool END) tools FROM discoveries WHERE job=?1 GROUP BY url_id)
		SELECT coalesce(sum(events),0), count(*), count(DISTINCT u.endpoint),
		count(DISTINCT u.host), coalesce(sum(tools>1),0), (SELECT count(DISTINCT url) FROM out_of_scope WHERE job=?1),
		(SELECT count(*) FROM (SELECT DISTINCT method, target FROM routes WHERE job=?1))
		FROM x JOIN urls u ON u.id=x.url_id`, jobSeq).
		Scan(&st.Discoveries, &st.UniqueURLs, &st.Endpoints, &st.Hosts, &st.MultiTool, &st.OutOfScope, &st.Routes)
	if err != nil {
		return st, err
	}
	err = s.r.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM (SELECT host FROM surface WHERE job=?1 AND in_scope UNION SELECT u.host FROM discoveries d JOIN urls u ON u.id=d.url_id WHERE d.job=?1)),
		(SELECT count(DISTINCT host) FROM surface WHERE job=?1 AND NOT in_scope),
		(SELECT count(*) FROM (SELECT DISTINCT host, address, port FROM surface WHERE job=?1 AND in_scope AND port>0))`, jobSeq).
		Scan(&st.Names, &st.NamesOut, &st.Services)
	if err != nil {
		return st, err
	}
	rows, err := s.r.QueryContext(ctx, "SELECT tool, count(DISTINCT url_id) FROM discoveries WHERE job=? GROUP BY tool", jobSeq)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var tool string
		var n int64
		if err := rows.Scan(&tool, &n); err != nil {
			return st, err
		}
		st.URLsByTool[tool] = n
	}
	if err := rows.Err(); err != nil {
		return st, err
	}
	tasks, err := s.Tasks(ctx, jobSeq)
	if err != nil {
		return st, err
	}
	for _, t := range tasks {
		st.TasksByState[string(t.State)]++
		st.Retries += int64(max(t.Attempts-1, 0))
		st.Requests += t.Stats.Requests
		st.Shared += t.Stats.Shared
		st.CPUMillis += t.Stats.CPUMillis
		st.MaxRSSKBytes = max(st.MaxRSSKBytes, t.Stats.MaxRSSKBytes)
		if t.Stats.TimedOut {
			st.TimedOut++
		}
		if len(t.Stats.Warnings) > 0 {
			st.Warnings++
		}
		if t.Stats.BudgetHit {
			st.BudgetHit++
		}
		for k, n := range t.Stats.Blocked {
			st.Blocked[k] += n
		}
	}
	return st, nil
}
