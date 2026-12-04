using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Web.Script.Serialization;

class CrapiDosBlock {
    const string Host = "192.168.1.5";
    const string Ports = "8888"; // Portas TCP do site publicadas na LAN deste host.
    const string Group = "crAPI Wazuh 100123";
    static readonly JavaScriptSerializer Json = new JavaScriptSerializer { MaxJsonLength = 4194304 };
    static readonly string Log = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "..", "crapi-dos-response.jsonl");
    static Dictionary<string, object> record = new Dictionary<string, object>();

    static Dictionary<string, object> ReadMessage() {
        return Json.Deserialize<Dictionary<string, object>>(Console.ReadLine());
    }
    static DateTimeOffset Stamp(object value) {
        return DateTimeOffset.Parse(Convert.ToString(value), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
    }
    static void Save(string status) {
        record["status"] = status;
        record["logged_utc"] = DateTimeOffset.UtcNow.ToString("o");
        // Different origins can trigger the response concurrently.
        for (int i = 0; ; i++) {
            try { File.AppendAllText(Log, Json.Serialize(record) + Environment.NewLine, new UTF8Encoding(false)); return; }
            catch (IOException) { if (i == 5) throw; System.Threading.Thread.Sleep(20 * (i + 1)); }
        }
    }

    static int Main() {
        var entered = DateTimeOffset.UtcNow;
        var elapsed = Stopwatch.StartNew();
        try {
            var msg = ReadMessage();
            var action = (string)msg["command"];
            var args = (Dictionary<string, object>)msg["parameters"];
            var alert = (Dictionary<string, object>)args["alert"];
            var data = (Dictionary<string, object>)alert["data"];
            var rule = (Dictionary<string, object>)alert["rule"];
            var agent = (Dictionary<string, object>)alert["agent"];
            var source = Convert.ToString(data["src_ip"]);
            IPAddress ip;
            if ((action != "add" && action != "delete") || Convert.ToString(rule["id"]) != "100123" ||
                Convert.ToString(agent["id"]) != "001" || Convert.ToString(data["dest_ip"]) != Host ||
                Convert.ToString(data["dest_port"]) != "8888" || !IPAddress.TryParse(source, out ip) ||
                ip.AddressFamily != AddressFamily.InterNetwork || ip.ToString() != source ||
                source == Host || IPAddress.IsLoopback(ip) || ip.GetAddressBytes()[0] == 0 ||
                ip.GetAddressBytes()[0] >= 224)
                throw new InvalidDataException("Evento fora do escopo da resposta crAPI.");

            record["alert_id"] = alert["id"];
            record["action"] = action;
            record["src_ip"] = source;
            record["ports"] = Ports;
            record["handler_start_utc"] = entered.ToString("o");
            var name = Group + " " + source;
            if (action == "add") {
                Console.WriteLine(Json.Serialize(new { version = 1, origin = new { name = "crapi-dos-block", module = "active-response" },
                    command = "check_keys", parameters = new { keys = new[] { name } } }));
                Console.Out.Flush();
                var decision = (string)ReadMessage()["command"];
                if (decision == "abort") { Save("duplicate"); return 0; }
                if (decision != "continue") throw new InvalidDataException("Resposta inesperada de execd.");
            }
            dynamic policy = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true));
            if (action == "delete") {
                policy.Rules.Remove(name);
                Save("removed");
                return 0;
            }
            var alertTime = Stamp(alert["timestamp"]);
            dynamic block = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", true));
            block.Name = name;
            block.Grouping = Group;
            block.Protocol = 6;
            block.LocalAddresses = Host;
            block.LocalPorts = Ports;
            block.RemoteAddresses = source;
            block.Direction = 1; // inbound
            block.Profiles = Int32.MaxValue;
            block.Action = 0; // block
            block.Enabled = true;
            policy.Rules.Add(block);
            var installed = DateTimeOffset.UtcNow;
            record["handler_ms"] = Math.Round(elapsed.Elapsed.TotalMilliseconds, 1);
            record["rule_added_utc"] = installed.ToString("o");
            record["alert_utc"] = alertTime.UtcDateTime.ToString("o");
            record["alert_to_rule_ms"] = Math.Round((installed - alertTime).TotalMilliseconds, 1);
            if (data.ContainsKey("timestamp")) record["eve_timestamp"] = data["timestamp"];
            Save("installed");
            return 0;
        } catch (Exception e) {
            record["error"] = e.Message;
            Save("error");
            return 1;
        }
    }
}
