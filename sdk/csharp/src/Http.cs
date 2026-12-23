using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Wardfix
{
    /// <summary>The limits of sdk/SPEC.md, sections 5 and 11. Tests use smaller ones, so that they need neither gigabytes nor minutes.</summary>
    internal sealed class Limits
    {
        internal int Answer = 4 * 1024 * 1024, PayloadAnswer = 700 * 1024 * 1024;
        internal TimeSpan PayloadTime = TimeSpan.FromSeconds(600);
        internal TimeSpan Stall = TimeSpan.FromSeconds(30);        // a download may bring nothing for this long
        internal TimeSpan SlowGrace = TimeSpan.FromMinutes(10);    // after this it has to reach the average below
        internal double BytesPerSecond = 16 * 1024;
        internal Func<string, long?> FreeSpace = Disk.FreeSpace;
        internal Action<FileStream> Flush = file => file.Flush(true);
    }

    internal sealed class Reply
    {
        internal int Status;
        internal byte[] Content;
    }

    /// <summary>
    /// One request after the other over HttpClient, each with its own connection and a hard end. What HttpClient says when something
    /// fails can contain the address, and a download address is a private link: only the kind of the error is passed on.
    /// </summary>
    internal sealed class Http : IDisposable
    {
        private const string UserAgent = "wardfix-csharp/" + WardfixClient.SdkVersion;
        private static readonly bool OnFramework =
            RuntimeInformation.FrameworkDescription.StartsWith(".NET Framework", StringComparison.Ordinal);

        private readonly string _server;
        private readonly TimeSpan _timeout;
        private readonly WardfixOptions _options;
        private readonly X509Certificate2Collection _extra;
        private readonly Lazy<HttpClient> _direct, _proxied;

        internal Http(string server, WardfixOptions options)
        {
            _server = server;
            _timeout = options.Timeout;
            _options = options;
            _extra = string.IsNullOrEmpty(options.CaFile) ? null : ReadCertificates(options.CaFile);
            _direct = new Lazy<HttpClient>(() => Make(false));
            _proxied = new Lazy<HttpClient>(() => Make(true));
        }

        private HttpClient Make(bool proxied)
        {
            var handler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = proxied, AutomaticDecompression = DecompressionMethods.None };
            if (proxied)
            {
                if (_options.Proxy != null) handler.Proxy = _options.Proxy;
                if (_options.ProxyCredentials != null) handler.DefaultProxyCredentials = _options.ProxyCredentials;
            }
            // An old program on .NET Framework would still start with TLS 1.0. This is for our connections only; the settings of the
            // program in ServicePointManager stay as they are. On .NET the system chooses the newest version by itself.
            if (OnFramework) handler.SslProtocols = SslProtocols.Tls12;
            // Always set: otherwise .NET Framework would ask ServicePointManager.ServerCertificateValidationCallback, and a program that
            // accepts everything there for a device of its own would take our check away too.
            handler.ServerCertificateCustomValidationCallback = (request, certificate, chain, errors) => IsTrusted(certificate, chain, errors);
            return new HttpClient(handler, true) { Timeout = Timeout.InfiniteTimeSpan }; // the limits are below
        }

        // -- certificates --

        private static X509Certificate2Collection ReadCertificates(string path)
        {
            var found = new X509Certificate2Collection();
            try
            {
                byte[] bytes = File.ReadAllBytes(path);
                string text = Encoding.ASCII.GetString(bytes);
                const string begin = "-----BEGIN CERTIFICATE-----", end = "-----END CERTIFICATE-----";
                int at = 0;
                while ((at = text.IndexOf(begin, at, StringComparison.Ordinal)) >= 0)
                {
                    int stop = text.IndexOf(end, at, StringComparison.Ordinal);
                    if (stop < 0) break;
                    at += begin.Length;
                    found.Add(new X509Certificate2(Convert.FromBase64String(text.Substring(at, stop - at))));
                    at = stop;
                }
                if (found.Count == 0) found.Add(new X509Certificate2(bytes)); // one certificate in binary form
            }
            catch (Exception e)
            {
                if (e is OutOfMemoryException) throw;
                throw new WardfixException("CaFile is not a readable file with certificates");
            }
            return found;
        }

        /// <summary>What the system trusts, and in addition chains that end in one of the certificates the program named.</summary>
        private bool IsTrusted(X509Certificate2 certificate, X509Chain theirs, SslPolicyErrors errors)
        {
            if (errors == SslPolicyErrors.None) return true;
            // A wrong name or a missing certificate stays wrong. Only "I do not know who issued this" can be put right.
            if (_extra == null || certificate == null || errors != SslPolicyErrors.RemoteCertificateChainErrors) return false;
            using (var chain = new X509Chain())
            {
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // as HttpClient itself does
                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                chain.ChainPolicy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.1")); // for a server
                chain.ChainPolicy.ExtraStore.AddRange(_extra);
                if (theirs != null)
                    foreach (X509ChainElement element in theirs.ChainElements) chain.ChainPolicy.ExtraStore.Add(element.Certificate);
                if (!chain.Build(certificate) || chain.ChainElements.Count == 0) return false;
                foreach (X509ChainStatus status in chain.ChainStatus)
                    if ((status.Status & ~(X509ChainStatusFlags.UntrustedRoot | X509ChainStatusFlags.PartialChain)) != 0) return false;
                string last = Convert.ToBase64String(chain.ChainElements[chain.ChainElements.Count - 1].Certificate.RawData);
                foreach (X509Certificate2 trusted in _extra)
                    if (Convert.ToBase64String(trusted.RawData) == last) return true;
                return false;
            }
        }

        // -- limits --

        /// <summary>
        /// Waits for <paramref name="work"/>, but not longer than <paramref name="limit"/>, even if it does not react to being cancelled
        /// (a name lookup that hangs). What comes later is thrown away.
        /// </summary>
        private static async Task<T> Limited<T>(Task<T> work, TimeSpan limit, CancellationToken stop)
        {
            using (CancellationTokenSource timer = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                Task delay = Task.Delay(limit > TimeSpan.Zero ? limit : TimeSpan.Zero, timer.Token);
                Task first = await Task.WhenAny(work, delay).ConfigureAwait(false);
                if (first == work)
                {
                    timer.Cancel();
                    return await work.ConfigureAwait(false);
                }
            }
            Task ignored = work.ContinueWith(late =>
            {
                if (late.Status != TaskStatus.RanToCompletion)
                {
                    GC.KeepAlive(late.Exception); // looked at, so nobody reports it as unobserved
                    return;
                }
                var result = late.Result as IDisposable;
                if (result != null) result.Dispose();
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            stop.ThrowIfCancellationRequested();
            throw new NetworkException("Timeout");
        }

        private static TimeSpan Smaller(TimeSpan a, TimeSpan b)
        {
            return a < b ? a : b;
        }

        /// <summary>Kinds and codes only, never a text of the system.</summary>
        internal static string Describe(Exception e)
        {
            var text = new StringBuilder();
            for (int i = 0; e != null && i < 6; i++, e = e.InnerException)
            {
                if (text.Length > 0) text.Append(" / ");
                text.Append(e.GetType().Name);
                var web = e as WebException;
                var socket = e as SocketException;
                if (web != null) text.Append(' ').Append(web.Status);
                if (socket != null) text.Append(' ').Append(socket.SocketErrorCode);
            }
            return text.ToString();
        }

        /// <summary>What the caller gets instead of <paramref name="e"/>.</summary>
        private static Exception Translate(Exception e, CancellationToken stop)
        {
            if (e is WardfixException || e is OutOfMemoryException) return e;
            if (stop.IsCancellationRequested) return new OperationCanceledException(stop);
            return new NetworkException(e is OperationCanceledException ? "Timeout" : Describe(e));
        }

        // -- requests --

        /// <summary>The body of a request, which also says when the connection is there and sending begins.</summary>
        private sealed class Body : ByteArrayContent
        {
            internal readonly TaskCompletionSource<bool> Connected = new TaskCompletionSource<bool>();

            internal Body(byte[] bytes, string type) : base(bytes)
            {
                Headers.ContentType = new MediaTypeHeaderValue(type);
            }

            protected override Task SerializeToStreamAsync(Stream stream, TransportContext context)
            {
                Task.Run(() => Connected.TrySetResult(true));
                return base.SerializeToStreamAsync(stream, context);
            }
        }

        private HttpClient ClientFor(Uri address)
        {
            bool local = Documents.IsLocal(address.Host.Trim('[', ']'));
            return (local || !_options.UseProxy ? _direct : _proxied).Value;
        }

        private static HttpRequestMessage Request(HttpMethod method, Uri address)
        {
            var request = new HttpRequestMessage(method, address);
            request.Headers.TryAddWithoutValidation("Accept-Encoding", "identity");
            request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
            request.Headers.ExpectContinue = false;
            // A connection used twice may be closed by the server at the wrong moment. Then the library either sends the same request
            // again by itself, which the protocol does not want, or fails for no real reason.
            request.Headers.ConnectionClose = true;
            return request;
        }

        internal async Task<Reply> Post(string path, byte[] body, string type, int limit, TimeSpan total, CancellationToken stop)
        {
            Exception problem;
            HttpResponseMessage response = null;
            var watch = System.Diagnostics.Stopwatch.StartNew();
            using (CancellationTokenSource abort = CancellationTokenSource.CreateLinkedTokenSource(stop))
            {
                try
                {
                    var address = new Uri(_server + path);
                    HttpRequestMessage request = Request(HttpMethod.Post, address);
                    var content = new Body(body, type);
                    request.Content = content;
                    HttpClient client = ClientFor(address);
                    CancellationToken aborted = abort.Token;
                    // In a task of its own: parts of the way to the first wait (proxy, name lookup) are not asynchronous everywhere.
                    Task<HttpResponseMessage> sending = Task.Run(() => client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, aborted));
                    Task firstNews = Task.WhenAny(sending, content.Connected.Task);
                    await Task.WhenAny(firstNews, Task.Delay(Smaller(_timeout, total), aborted)).ConfigureAwait(false);
                    TimeSpan left = firstNews.IsCompleted ? Smaller(_timeout, total - watch.Elapsed) : TimeSpan.Zero;
                    response = await Limited(sending, left, stop).ConfigureAwait(false);
                    byte[] answer = await ReadAll(response, limit, total, watch, stop).ConfigureAwait(false);
                    return new Reply { Status = (int)response.StatusCode, Content = answer };
                }
                catch (Exception e)
                {
                    problem = Translate(e, stop);
                    if (problem == e) throw;
                }
                finally
                {
                    abort.Cancel();
                    if (response != null) response.Dispose();
                }
            }
            throw problem;
        }

        private async Task<byte[]> ReadAll(HttpResponseMessage response, int limit, TimeSpan total, System.Diagnostics.Stopwatch watch,
                                           CancellationToken stop)
        {
            long? expected = response.Content.Headers.ContentLength;
            if (expected > limit) throw new NetworkException("the answer is too large");
            Stream stream = await Limited(response.Content.ReadAsStreamAsync(), Smaller(_timeout, total - watch.Elapsed), stop).ConfigureAwait(false);
            var all = new MemoryStream();
            var block = new byte[1 << 16];
            while (true)
            {
                int n = await Limited(stream.ReadAsync(block, 0, block.Length), Smaller(_timeout, total - watch.Elapsed), stop).ConfigureAwait(false);
                if (n <= 0) break;
                if (all.Length + n > limit) throw new NetworkException("the answer is too large");
                all.Write(block, 0, n);
                if (watch.Elapsed > total) throw new NetworkException("Timeout");
            }
            if (expected != null && all.Length < expected) throw new NetworkException("the answer was cut short"); // .NET Framework does not notice
            return all.ToArray();
        }

        /// <summary>The start of an answer to a download. Redirects are for the caller.</summary>
        internal async Task<Download> Get(string url, long from, TimeSpan stall, CancellationToken stop)
        {
            Exception problem;
            CancellationTokenSource abort = CancellationTokenSource.CreateLinkedTokenSource(stop);
            HttpResponseMessage response = null;
            try
            {
                var address = new Uri(url);
                HttpRequestMessage request = Request(HttpMethod.Get, address);
                if (from > 0) request.Headers.Range = new RangeHeaderValue(from, null);
                HttpClient client = ClientFor(address);
                CancellationToken aborted = abort.Token;
                Task<HttpResponseMessage> sending = Task.Run(() => client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, aborted));
                response = await Limited(sending, _timeout + stall, stop).ConfigureAwait(false);
                Stream stream = await Limited(response.Content.ReadAsStreamAsync(), stall, stop).ConfigureAwait(false);
                return new Download(response, stream, abort, stall);
            }
            catch (Exception e)
            {
                abort.Cancel();
                if (response != null) response.Dispose();
                abort.Dispose();
                problem = Translate(e, stop);
                if (problem == e) throw;
            }
            throw problem;
        }

        internal sealed class Download : IDisposable
        {
            private readonly HttpResponseMessage _response;
            private readonly Stream _stream;
            private readonly CancellationTokenSource _abort;
            private readonly TimeSpan _stall;

            internal Download(HttpResponseMessage response, Stream stream, CancellationTokenSource abort, TimeSpan stall)
            {
                _response = response;
                _stream = stream;
                _abort = abort;
                _stall = stall;
            }

            internal int Status
            {
                get { return (int)_response.StatusCode; }
            }

            internal long? Length
            {
                get { return _response.Content.Headers.ContentLength; }
            }

            /// <summary>The text of a header, or "" when it is missing or there more than once.</summary>
            internal string Header(string name)
            {
                IEnumerable<string> values;
                if (!_response.Headers.TryGetValues(name, out values) && !_response.Content.Headers.TryGetValues(name, out values)) return "";
                var all = new List<string>(values);
                return all.Count == 1 ? all[0] : "";
            }

            /// <summary>Whatever has arrived, at most one block; 0 at the end.</summary>
            internal async Task<int> Read(byte[] block, CancellationToken stop)
            {
                Exception problem;
                try
                {
                    return await Limited(_stream.ReadAsync(block, 0, block.Length), _stall, stop).ConfigureAwait(false);
                }
                catch (Exception e)
                {
                    problem = Translate(e, stop);
                    if (problem == e) throw;
                }
                throw problem;
            }

            public void Dispose()
            {
                try
                {
                    _abort.Cancel(); // otherwise .NET Framework reads the rest of the answer before it closes
                }
                finally
                {
                    _response.Dispose();
                    _abort.Dispose();
                }
            }
        }

        /// <summary>The number in a header that consists of digits only.</summary>
        internal static long? Number(string text)
        {
            long number;
            if (text.Length == 0 || text.Length > 18) return null;
            foreach (char c in text)
                if (c < '0' || c > '9') return null;
            return long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out number) ? number : (long?)null;
        }

        public void Dispose()
        {
            if (_direct.IsValueCreated) _direct.Value.Dispose();
            if (_proxied.IsValueCreated) _proxied.Value.Dispose();
        }
    }
}
