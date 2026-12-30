using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ReverseProxy.Tests;

/// <summary>Sends a request exactly as written. HttpClient would tidy up the odd ones that these tests are about.</summary>
internal static class RawHttp
{
    /// <returns>The whole response, or "" when the connection was cut without one.</returns>
    public static async Task<string> SendAsync(int port, string request, string from = "127.0.0.1")
    {
        using var client = new TcpClient(new IPEndPoint(IPAddress.Parse(from), 0));
        try
        {
            await client.ConnectAsync(IPAddress.Loopback, port);
            var stream = client.GetStream();
            await stream.WriteAsync(Encoding.Latin1.GetBytes(request));
            using var reader = new StreamReader(stream, Encoding.Latin1);
            return await reader.ReadToEndAsync().WaitAsync(TimeSpan.FromSeconds(20));
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionReset)
        {
            // Admission can abort the connection before ConnectAsync returns, before the first read or write.
            return "";
        }
        catch (IOException)
        {
            return "";
        }
    }
}

/// <summary>A server that gives every request the same answer, byte for byte. With an empty answer it just hangs up.</summary>
internal sealed class RawServer : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, TestPorts.Next());
    private readonly bool _crashes;

    /// <param name="crashes">Cuts the connection hard, as the system does for a program that crashed.</param>
    public RawServer(string answer, bool crashes = false)
    {
        _crashes = crashes;
        _listener.Start();
        _ = AnswerAsync(Encoding.Latin1.GetBytes(answer));
    }

    public string Address => $"http://{_listener.LocalEndpoint}";

    public ConcurrentQueue<string> Requests { get; } = new();

    public void Dispose() => _listener.Dispose();

    private async Task AnswerAsync(byte[] answer)
    {
        while (true)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync();
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
            {
                return;
            }

            _ = Task.Run(async () =>
            {
                using (client)
                {
                    var stream = client.GetStream();
                    var request = "";
                    var buffer = new byte[4096];
                    while (!request.Contains("\r\n\r\n") && await stream.ReadAsync(buffer) is > 0 and var count)
                    {
                        request += Encoding.Latin1.GetString(buffer, 0, count);
                    }

                    Requests.Enqueue(request);
                    await stream.WriteAsync(answer);
                    if (_crashes)
                    {
                        client.LingerState = new LingerOption(enable: true, seconds: 0);
                        client.Client.Close(); // Closing the stream first would end the connection properly.
                    }
                }
            });
        }
    }
}
