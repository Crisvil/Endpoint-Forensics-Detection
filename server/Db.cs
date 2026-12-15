using System.Reflection;
using Microsoft.Data.Sqlite;

namespace EFD.Server;

/// <summary>Small SQLite helper. Parameters come from an anonymous object: new { id = 1 } binds $id.</summary>
public class Db
{
    readonly string _cs;
    public Db(string path)
    {
        _cs = new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared }.ToString();
        Exec("PRAGMA journal_mode=WAL;");
        Exec(Schema);
        Migrate();
        // One searchable stream for the SIEM view: scan findings, live web & app protection events, admin audit and scan jobs.
        Exec("DROP VIEW IF EXISTS siem_events");
        Exec(@"CREATE VIEW siem_events AS
            SELECT 'finding' AS source, f.id AS src_id, r.received AS time, f.agent_id AS agent_id, a.hostname AS host, f.severity AS severity, f.module AS kind,
                   f.category AS category, f.indicator AS title, COALESCE(f.path,'') || CASE WHEN COALESCE(f.evidence,'') = '' THEN '' ELSE ' | ' || f.evidence END AS detail, '' AS actor, f.owasp AS owasp
              FROM findings f JOIN reports r ON r.id = f.report_id LEFT JOIN agents a ON a.id = f.agent_id
            UNION ALL
            SELECT 'web', e.id, e.time, e.agent_id, a.hostname, e.severity, e.kind, e.verdict, e.target,
                   COALESCE(e.process,'') || CASE WHEN COALESCE(e.detail,'') = '' THEN '' ELSE ' | ' || e.detail END, '', NULL
              FROM web_events e LEFT JOIN agents a ON a.id = e.agent_id
            UNION ALL
            SELECT 'audit', u.id, u.time, NULL, u.target, 'Info', u.action, 'Audit', u.action || ' ' || COALESCE(u.target,''), COALESCE(u.detail,''), u.actor, NULL FROM audit u
            UNION ALL
            SELECT 'job', j.id, j.created, j.agent_id, a.hostname, CASE WHEN j.status = 'failed' THEN 'Low' ELSE 'Info' END, j.kind, j.status,
                   'Job ' || j.kind || ' ' || j.status, COALESCE(j.message,''), COALESCE(j.created_by,''), NULL
              FROM jobs j LEFT JOIN agents a ON a.id = j.agent_id");
    }

    void Migrate()
    {
        Exec("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied TEXT NOT NULL)");
        var migrations = new (int Version, Action<SqliteConnection, SqliteTransaction> Apply)[]
        {
            (1, (_, _) => { }),
            (2, (conn, tx) =>
            {
                AddColumn(conn, tx, "agents", "sig_version", "TEXT");
                AddColumn(conn, tx, "agents", "inventory", "TEXT");
                AddColumn(conn, tx, "agents", "inventory_at", "TEXT");
                AddColumn(conn, tx, "admins", "role", "TEXT NOT NULL DEFAULT 'Admin'");
                AddColumn(conn, tx, "admins", "disabled", "INTEGER NOT NULL DEFAULT 0");
                AddColumn(conn, tx, "jobs", "params", "TEXT");
                AddColumn(conn, tx, "jobs", "result", "TEXT");
                AddColumn(conn, tx, "agents", "isolated", "INTEGER NOT NULL DEFAULT 0");
                AddColumn(conn, tx, "agents", "policy_state", "TEXT");
                AddColumn(conn, tx, "agents", "webguard", "TEXT");
                AddColumn(conn, tx, "agents", "protection_sha", "TEXT");
                AddColumn(conn, tx, "findings", "owasp", "TEXT");
                AddColumn(conn, tx, "findings", "confidence", "INTEGER");
                AddColumn(conn, tx, "findings", "signals", "TEXT");
                AddColumn(conn, tx, "findings", "risk", "INTEGER");
                AddColumn(conn, tx, "findings", "check_name", "TEXT");
                AddColumn(conn, tx, "reports", "extra", "TEXT");
            }),
            (3, (conn, tx) => Exec(@"
                CREATE TABLE IF NOT EXISTS web_events (id INTEGER PRIMARY KEY, agent_id TEXT NOT NULL, time TEXT, kind TEXT, severity TEXT, target TEXT, verdict TEXT, process TEXT, detail TEXT, received TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS ix_web_events_agent ON web_events(agent_id, time);
                CREATE INDEX IF NOT EXISTS ix_web_events_time ON web_events(time);
                CREATE TABLE IF NOT EXISTS siem_alerts (id INTEGER PRIMARY KEY, rule_id TEXT NOT NULL, rule_name TEXT, severity TEXT, group_key TEXT, agent_id TEXT, hostname TEXT,
                    title TEXT, detail TEXT, owasp TEXT, technique TEXT, first_seen TEXT, last_seen TEXT, hits INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'New',
                    assignee TEXT, notes TEXT, created TEXT NOT NULL, updated TEXT);
                CREATE INDEX IF NOT EXISTS ix_siem_alerts_open ON siem_alerts(rule_id, group_key, status);
                CREATE INDEX IF NOT EXISTS ix_siem_alerts_time ON siem_alerts(last_seen);
                CREATE TABLE IF NOT EXISTS siem_saved (id INTEGER PRIMARY KEY, name TEXT NOT NULL, query TEXT NOT NULL, created_by TEXT, created TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS ix_reports_received ON reports(received);
                CREATE INDEX IF NOT EXISTS ix_audit_time ON audit(time);
                CREATE INDEX IF NOT EXISTS ix_jobs_created ON jobs(created);
                CREATE TABLE IF NOT EXISTS invites (id INTEGER PRIMARY KEY, code_hash TEXT UNIQUE NOT NULL, role TEXT NOT NULL, note TEXT, created_by TEXT, created TEXT NOT NULL, expires TEXT NOT NULL, used_by TEXT, used TEXT);", null, conn, tx))
        };

        foreach (var migration in migrations)
        {
            if (Scalar("SELECT 1 FROM schema_migrations WHERE version=$v", new { v = migration.Version }) != null)
                continue;
            using var conn = Open();
            using var tx = conn.BeginTransaction();
            migration.Apply(conn, tx);
            Exec("INSERT INTO schema_migrations(version,applied) VALUES($v,$n)",
                new { v = migration.Version, n = Now() }, conn, tx);
            tx.Commit();
        }
    }

    void AddColumn(SqliteConnection conn, SqliteTransaction tx, string table, string column, string definition)
    {
        bool exists;
        using (var cmd = conn.CreateCommand())
        {
            cmd.Transaction = tx;
            cmd.CommandText = $"PRAGMA table_info({table})";
            using var reader = cmd.ExecuteReader();
            exists = false;
            while (reader.Read())
                if (string.Equals(reader.GetString(1), column, StringComparison.OrdinalIgnoreCase))
                {
                    exists = true;
                    break;
                }
        }
        if (exists) return;
        Exec($"ALTER TABLE {table} ADD COLUMN {column} {definition}", conn: conn, tx: tx);
    }

    const string Schema = @"
CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE, pw_hash TEXT NOT NULL, created TEXT NOT NULL, last_login TEXT);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, admin_id INTEGER NOT NULL, csrf TEXT NOT NULL, created TEXT NOT NULL, expires TEXT NOT NULL, ip TEXT);
CREATE TABLE IF NOT EXISTS enroll_tokens (id INTEGER PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, label TEXT, created_by TEXT, created TEXT NOT NULL, expires TEXT NOT NULL, uses_left INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS agents (id TEXT PRIMARY KEY, hostname TEXT, key_hash TEXT NOT NULL, label TEXT, os TEXT, ip TEXT, username TEXT, efd_version TEXT,
    defender TEXT, enrolled TEXT NOT NULL, last_seen TEXT, last_verdict TEXT, last_report TEXT, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY, agent_id TEXT NOT NULL, kind TEXT, source TEXT, verdict TEXT, critical INTEGER, high INTEGER, medium INTEGER, low INTEGER,
    received TEXT NOT NULL, collected TEXT, folder TEXT, summary TEXT, job_id INTEGER);
CREATE INDEX IF NOT EXISTS ix_reports_agent ON reports(agent_id, received);
CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY, report_id INTEGER NOT NULL, agent_id TEXT NOT NULL, module TEXT, severity TEXT, category TEXT, indicator TEXT,
    evidence TEXT, path TEXT, action TEXT);
CREATE INDEX IF NOT EXISTS ix_findings_report ON findings(report_id);
CREATE INDEX IF NOT EXISTS ix_findings_sev ON findings(severity);
CREATE TABLE IF NOT EXISTS jobs (id INTEGER PRIMARY KEY, agent_id TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL, created_by TEXT, created TEXT NOT NULL,
    dispatched TEXT, finished TEXT, message TEXT, report_id INTEGER);
CREATE INDEX IF NOT EXISTS ix_jobs_agent ON jobs(agent_id, status);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, time TEXT NOT NULL, actor TEXT, action TEXT, target TEXT, detail TEXT, ip TEXT);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS actions (id INTEGER PRIMARY KEY, agent_id TEXT NOT NULL, time TEXT, user TEXT, action TEXT, target TEXT, detail TEXT, result TEXT, source TEXT, received TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ux_actions ON actions(agent_id, time, action, target);
CREATE TABLE IF NOT EXISTS packages (kind TEXT PRIMARY KEY, version TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL, notes TEXT, uploaded TEXT NOT NULL, uploaded_by TEXT);
";

    public SqliteConnection Open() { var c = new SqliteConnection(_cs); c.Open(); return c; }

    static void Bind(SqliteCommand cmd, object args)
    {
        if (args == null) return;
        if (args is IDictionary<string, object> d) { foreach (var kv in d) cmd.Parameters.AddWithValue("$" + kv.Key, kv.Value ?? DBNull.Value); return; }
        foreach (PropertyInfo p in args.GetType().GetProperties())
            cmd.Parameters.AddWithValue("$" + p.Name, p.GetValue(args) ?? DBNull.Value);
    }

    public int Exec(string sql, object args = null, SqliteConnection conn = null, SqliteTransaction tx = null)
    {
        var c = conn ?? Open();
        try
        {
            using var cmd = c.CreateCommand();
            cmd.CommandText = sql; cmd.Transaction = tx;
            Bind(cmd, args);
            return cmd.ExecuteNonQuery();
        }
        finally { if (conn == null) c.Dispose(); }
    }

    public object Scalar(string sql, object args = null, SqliteConnection conn = null, SqliteTransaction tx = null)
    {
        var c = conn ?? Open();
        try
        {
            using var cmd = c.CreateCommand();
            cmd.CommandText = sql; cmd.Transaction = tx;
            Bind(cmd, args);
            var v = cmd.ExecuteScalar();
            return v is DBNull ? null : v;
        }
        finally { if (conn == null) c.Dispose(); }
    }

    public List<Dictionary<string, object>> Query(string sql, object args = null, SqliteConnection conn = null, SqliteTransaction tx = null)
    {
        var c = conn ?? Open();
        try { return QueryOn(c, tx, sql, args); } finally { if (conn == null) c.Dispose(); }
    }

    static List<Dictionary<string, object>> QueryOn(SqliteConnection c, SqliteTransaction tx, string sql, object args)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql; cmd.Transaction = tx;
        Bind(cmd, args);
        using var r = cmd.ExecuteReader();
        var list = new List<Dictionary<string, object>>();
        while (r.Read())
        {
            var row = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < r.FieldCount; i++) row[r.GetName(i)] = r.IsDBNull(i) ? null : r.GetValue(i);
            list.Add(row);
        }
        return list;
    }

    public Dictionary<string, object> One(string sql, object args = null) => Query(sql, args).FirstOrDefault();

    public static string Now() => DateTime.UtcNow.ToString("o");

    public string Setting(string key, string fallback = null) => Scalar("SELECT value FROM settings WHERE key=$k", new { k = key })?.ToString() ?? fallback;
    public void SetSetting(string key, string value) => Exec("INSERT INTO settings(key,value) VALUES($k,$v) ON CONFLICT(key) DO UPDATE SET value=excluded.value", new { k = key, v = value });

    public void BackupTo(string path)
    {
        using var source = Open();
        using var destination = new SqliteConnection(
            new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate }.ToString());
        destination.Open();
        source.BackupDatabase(destination);
    }
}
