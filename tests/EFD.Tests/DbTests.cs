using EFD.Server;
using Microsoft.Data.Sqlite;

namespace EFD.Tests;

public sealed class DbTests
{
    [Fact]
    public void ConstructorCreatesCoreSchemaAndAcceptsParameterizedQueries()
    {
        string path = Path.Combine(Path.GetTempPath(), "efd-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            var db = new Db(path);

            db.Exec("INSERT INTO admins(username,pw_hash,created) VALUES($u,$h,$n)",
                new { u = "test-admin", h = "hash", n = Db.Now() });

            Assert.Single(db.Query("SELECT * FROM admins WHERE username=$u",
                new { u = "test-admin" }));
            Assert.Equal(1L, Convert.ToInt64(db.Scalar(
                "SELECT COUNT(*) FROM schema_migrations WHERE version=1")));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (File.Exists(path)) File.Delete(path);
        }
    }

    [Fact]
    public void ConstructorMigratesAnExistingDatabaseAndIsIdempotent()
        {
            string path = Path.Combine(Path.GetTempPath(), "efd-legacy-" + Guid.NewGuid().ToString("N") + ".db");
            try
            {
                using (var connection = new SqliteConnection($"Data Source={path}"))
                {
                    connection.Open();
                    using var command = connection.CreateCommand();
                    command.CommandText = """
                        CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, created TEXT NOT NULL, last_login TEXT);
                        CREATE TABLE agents (id TEXT PRIMARY KEY, hostname TEXT, key_hash TEXT NOT NULL, label TEXT, os TEXT, ip TEXT, username TEXT, efd_version TEXT,
                            defender TEXT, enrolled TEXT NOT NULL, last_seen TEXT, last_verdict TEXT, last_report TEXT, revoked INTEGER NOT NULL DEFAULT 0);
                        CREATE TABLE jobs (id INTEGER PRIMARY KEY, agent_id TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL, created_by TEXT, created TEXT NOT NULL,
                            dispatched TEXT, finished TEXT, message TEXT, report_id INTEGER);
                        CREATE TABLE findings (id INTEGER PRIMARY KEY, report_id INTEGER NOT NULL, agent_id TEXT NOT NULL, module TEXT, severity TEXT, category TEXT, indicator TEXT,
                            evidence TEXT, path TEXT, action TEXT);
                        CREATE TABLE reports (id INTEGER PRIMARY KEY, agent_id TEXT NOT NULL, kind TEXT, source TEXT, verdict TEXT, critical INTEGER, high INTEGER, medium INTEGER, low INTEGER,
                            received TEXT NOT NULL, collected TEXT, folder TEXT, summary TEXT, job_id INTEGER);
                        CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, admin_id INTEGER NOT NULL, csrf TEXT NOT NULL, created TEXT NOT NULL, expires TEXT NOT NULL, ip TEXT);
                        CREATE TABLE enroll_tokens (id INTEGER PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, label TEXT, created_by TEXT, created TEXT NOT NULL, expires TEXT NOT NULL, uses_left INTEGER NOT NULL DEFAULT 1);
                        CREATE TABLE audit (id INTEGER PRIMARY KEY, time TEXT NOT NULL, actor TEXT, action TEXT, target TEXT, detail TEXT, ip TEXT);
                        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
                        CREATE TABLE actions (id INTEGER PRIMARY KEY, agent_id TEXT NOT NULL, time TEXT, user TEXT, action TEXT, target TEXT, detail TEXT, result TEXT, source TEXT, received TEXT NOT NULL);
                        CREATE TABLE packages (kind TEXT PRIMARY KEY, version TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL, notes TEXT, uploaded TEXT NOT NULL, uploaded_by TEXT);
                        CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied TEXT NOT NULL);
                        INSERT INTO schema_migrations(version,applied) VALUES(1,'2026-01-01T00:00:00Z');
                        """;
                    command.ExecuteNonQuery();
                }

                var db = new Db(path);
                new Db(path);

                Assert.Equal(3L, Convert.ToInt64(db.Scalar("SELECT COUNT(*) FROM schema_migrations")));
                Assert.Contains(db.Query("PRAGMA table_info(agents)"), c => (string)c["name"] == "inventory");
                Assert.Contains(db.Query("PRAGMA table_info(findings)"), c => (string)c["name"] == "risk");
            }
            finally
            {
                SqliteConnection.ClearAllPools();
                if (File.Exists(path)) File.Delete(path);
                if (File.Exists(path + "-shm")) File.Delete(path + "-shm");
                if (File.Exists(path + "-wal")) File.Delete(path + "-wal");
        }
    }
}
