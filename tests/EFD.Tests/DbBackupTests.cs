using EFD.Server;
using Microsoft.Data.Sqlite;

namespace EFD.Tests;

public sealed class DbBackupTests
{
    [Fact]
    public void BackupCreatesReadableCopy()
    {
        string data = Path.Combine(Path.GetTempPath(), "efd-source-" + Guid.NewGuid().ToString("N") + ".db");
        string backup = Path.Combine(Path.GetTempPath(), "efd-backup-" + Guid.NewGuid().ToString("N") + ".sqlite");
        try
        {
            var db = new Db(data);
            db.Exec("INSERT INTO admins(username,pw_hash,created) VALUES($u,$h,$n)",
                new { u = "backup-admin", h = "hash", n = Db.Now() });

            db.BackupTo(backup);

            var copy = new Db(backup);
            Assert.Single(copy.Query("SELECT * FROM admins WHERE username=$u",
                new { u = "backup-admin" }));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (File.Exists(data)) File.Delete(data);
            if (File.Exists(backup)) File.Delete(backup);
        }
    }
}
