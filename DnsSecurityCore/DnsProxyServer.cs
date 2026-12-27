using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace DnsSecurityCore
{
    public class DnsProxyServer
    {
        private readonly DatabaseManager _db;
        private readonly int _listenPort;
        private UdpClient? _listener;
        private CancellationTokenSource? _cts;
        private bool _isRunning;

        public DnsProxyServer(DatabaseManager db, int listenPort = 53530)
        {
            _db = db;
            _listenPort = listenPort;
        }

        public void Start()
        {
            if (_isRunning) return;
            _cts = new CancellationTokenSource();
            _listener = new UdpClient(_listenPort);
            _isRunning = true;

            Task.Run(() => ListenLoop(_cts.Token));
            Console.WriteLine($"DNS Proxy running on port {_listenPort}...");
        }

        public void Stop()
        {
            if (!_isRunning) return;
            _cts?.Cancel();
            _listener?.Close();
            _isRunning = false;
            Console.WriteLine("DNS Proxy stopped.");
        }

        private async Task ListenLoop(CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                try
                {
                    var result = await _listener!.ReceiveAsync(cancellationToken);
                    byte[] requestData = result.Buffer;
                    IPEndPoint clientEndPoint = result.RemoteEndPoint;

                    // Extract domain name from DNS query packet
                    string? domain = ExtractDomainFromDnsQuery(requestData);
                    if (!string.IsNullOrEmpty(domain))
                    {
                        var (pid, processName) = ProcessResolver.GetProcessByLocalPort(_listenPort);
                        _db.LogQuery(domain, processName, pid);
                        Console.WriteLine($"[DNS] Domain: {domain} requested by {processName} (PID: {pid})");
                    }

                    // Forward to upstream DNS (Google 8.8.8.8:53) asynchronously with a fresh UdpClient per request
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            using var upstreamClient = new UdpClient();
                            var upstreamEndPoint = new IPEndPoint(IPAddress.Parse("8.8.8.8"), 53);
                            await upstreamClient.SendAsync(requestData, requestData.Length, upstreamEndPoint);
                            var upstreamResult = await upstreamClient.ReceiveAsync(cancellationToken);

                            if (_listener != null && _isRunning)
                            {
                                await _listener.SendAsync(upstreamResult.Buffer, upstreamResult.Buffer.Length, clientEndPoint);
                            }
                        }
                        catch (Exception ex)
                        {
                            Console.WriteLine($"Error forwarding upstream: {ex.Message}");
                        }
                    }, cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Error in DNS proxy loop: {ex.Message}");
                }
            }
        }

        private string? ExtractDomainFromDnsQuery(byte[] data)
        {
            try
            {
                // DNS Header is 12 bytes. Question starts after.
                int offset = 12;
                if (data.Length <= offset) return null;

                System.Text.StringBuilder domainBuilder = new System.Text.StringBuilder();
                while (offset < data.Length)
                {
                    byte len = data[offset++];
                    if (len == 0) break;
                    if (offset + len > data.Length) break;

                    if (domainBuilder.Length > 0) domainBuilder.Append('.');
                    domainBuilder.Append(System.Text.Encoding.ASCII.GetString(data, offset, len));
                    offset += len;
                }

                return domainBuilder.ToString();
            }
            catch
            {
                return null;
            }
        }
    }
}
