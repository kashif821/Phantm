using System.Diagnostics;
using System.IO;
using MyProc = System.Diagnostics.Process;
using static System.Diagnostics.Process;
using System.Runtime.Serialization.Formatters.Binary;
using System.Net.Http;

class Edge {
    void Run(string cmd, string url, Stream stream) {
        var text = @"Process.Start(cmd)";
        var interp = $"value={MyProc.Start(cmd)}";
        Process.Start(cmd);
        Start(cmd);
        new BinaryFormatter().Deserialize(stream);
        File.Delete(cmd);
        Delete(cmd);
        HttpClient client = new HttpClient();
        client.GetAsync(url);
        new HttpClient().GetAsync(url);
        System.IO.File.Delete(cmd);
    }
}
