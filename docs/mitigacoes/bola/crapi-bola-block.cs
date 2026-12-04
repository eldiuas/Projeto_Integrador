using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

internal static class CrapiBolaBlock
{
    private const int BlockSeconds = 600;
    private const string SourceLog = @"D:\suricata\log\crapi-vehicle-token.jsonl";
    private static readonly string StateDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "crapi-bola-response");
    private static readonly string ResponseLog = Path.Combine(
        AppDomain.CurrentDomain.BaseDirectory, "..", "crapi-bola-response.jsonl");
    private static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 4 * 1024 * 1024 };

    private static string Field(Dictionary<string, object> entry, string key)
    {
        return Convert.ToString(entry[key], CultureInfo.InvariantCulture);
    }

    private static void Log(string status, string alertId, long expiry)
    {
        File.AppendAllText(ResponseLog, Json.Serialize(new {
            status = status, alert_id = alertId, timestamp = DateTimeOffset.UtcNow.ToString("o"),
            expires_unix_ms = expiry
        }) + Environment.NewLine, new UTF8Encoding(false));
    }

    private static long ReadExpiry(string path)
    {
        using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (var reader = new StreamReader(stream))
        {
            return long.Parse(reader.ReadLine(), NumberStyles.None, CultureInfo.InvariantCulture);
        }
    }

    private static void Install(string hash, string alertId)
    {
        if (!Directory.Exists(StateDirectory))
            throw new DirectoryNotFoundException("Crie a pasta de estado conforme o guia.");

        long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        foreach (string state in Directory.EnumerateFiles(StateDirectory, "*.block"))
        {
            if (ReadExpiry(state) <= now)
                File.Delete(state);
        }

        string destination = Path.Combine(StateDirectory, hash + ".block");
        if (File.Exists(destination))
        {
            Log("already_blocked", alertId, ReadExpiry(destination));
            return;
        }

        long expiry = DateTimeOffset.UtcNow.AddSeconds(BlockSeconds).ToUnixTimeMilliseconds();
        string temporary = Path.Combine(StateDirectory, Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            File.WriteAllText(temporary, expiry.ToString(CultureInfo.InvariantCulture) + "\n", Encoding.ASCII);
            File.Move(temporary, destination);
        }
        finally
        {
            if (File.Exists(temporary))
                File.Delete(temporary);
        }
        Log("installed", alertId, expiry);
    }

    public static int Main()
    {
        string alertId = "";
        try
        {
            var message = Json.Deserialize<Dictionary<string, object>>(Console.ReadLine());
            if (Field(message, "command") != "add")
                return 0;

            var parameters = (Dictionary<string, object>)message["parameters"];
            var alert = (Dictionary<string, object>)parameters["alert"];
            var agent = (Dictionary<string, object>)alert["agent"];
            var rule = (Dictionary<string, object>)alert["rule"];
            var data = (Dictionary<string, object>)alert["data"];
            alertId = Field(alert, "id");
            string hash = Field(data, "token_sha256");
            string ruleId = Field(rule, "id");
            string location = Field(alert, "location");
            bool vehicle = ruleId == "100103" && Field(data, "event_kind") == "crapi_vehicle_token" &&
                string.Equals(location, SourceLog, StringComparison.OrdinalIgnoreCase);
            bool report = ruleId == "100112" && Field(data, "event_kind") == "crapi_report_correlation" &&
                Field(data, "detection") == "sequential_ids" && Field(data, "schema_version") == "2" &&
                string.Equals(location, @"D:\projetoIntegrador\logs\crapi-report-correlations.jsonl", StringComparison.OrdinalIgnoreCase);
            if ((!vehicle && !report) || Field(agent, "id") != "001" ||
                Field(data, "dest_ip") != "192.168.1.5" ||
                Field(data, "dest_port") != "8888" || !Regex.IsMatch(hash, "\\A[a-f0-9]{64}\\z"))
            {
                Console.Error.WriteLine("Evento fora do escopo das regras BOLA.");
                return 1;
            }

            // Serializa respostas do mesmo agente para preservar o primeiro prazo.
            using (var gate = new Mutex(false, @"Local\crapi-bola-response"))
            {
                try
                {
                    if (!gate.WaitOne(TimeSpan.FromSeconds(5)))
                        throw new TimeoutException("Tempo de espera pelo estado local excedido.");
                }
                catch (AbandonedMutexException)
                {
                    // O sistema já concedeu a posse do mutex.
                }
                try { Install(report ? "report-" + hash : hash, alertId); }
                finally { gate.ReleaseMutex(); }
            }
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.GetType().Name + ": " + error.Message);
            try { Log("error", alertId, 0); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return 1;
        }
    }
}
