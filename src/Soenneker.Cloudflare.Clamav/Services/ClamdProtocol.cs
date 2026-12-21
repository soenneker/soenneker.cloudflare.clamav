using System;
using System.Buffers;
using System.Buffers.Binary;
using System.IO;
using System.Globalization;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Soenneker.Cloudflare.Clamav.Enums;
using Soenneker.Cloudflare.Clamav.Responses;
namespace Soenneker.Cloudflare.Clamav.Services;

/// <summary>Implements bounded, null-terminated ClamAV commands without parsing process exception messages.</summary>
public sealed class ClamdProtocol
{
    private static readonly string[] _dateFormats = ["ddd MMM d HH:mm:ss yyyy", "ddd MMM  d HH:mm:ss yyyy", "ddd MMM dd HH:mm:ss yyyy"];
    private static readonly byte[] _scan = "zINSTREAM\0"u8.ToArray();
    private static readonly byte[] _ping = "zPING\0"u8.ToArray();
    private static readonly byte[] _version = "zVERSION\0"u8.ToArray();

    public async ValueTask<string> Command(int port, string command, CancellationToken token)
    {
        using var client = new TcpClient();
        await client.ConnectAsync("127.0.0.1", port, token);
        await using NetworkStream stream = client.GetStream();
        byte[] request = command switch
        {
            "PING" => _ping,
            "VERSION" => _version,
            _ => Encoding.ASCII.GetBytes($"z{command}\0")
        };
        await stream.WriteAsync(request, token);
        return await ReadResponse(stream, token);
    }

    public async ValueTask<string> Scan(int port, string path, CancellationToken token)
    {
        using var client = new TcpClient();
        await client.ConnectAsync("127.0.0.1", port, token);
        await using NetworkStream stream = client.GetStream();
        await stream.WriteAsync(_scan, token);
        await using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.Asynchronous | FileOptions.SequentialScan);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            // Prefix each payload with its network-order length and send the frame in one write.
            int count;
            do
            {
                count = await input.ReadAsync(buffer.AsMemory(4, 65532), token);
                BinaryPrimitives.WriteInt32BigEndian(buffer, count);
                await stream.WriteAsync(buffer.AsMemory(0, count + 4), token);
            } while (count > 0);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
        return await ReadResponse(stream, token);
    }

    private static async ValueTask<string> ReadResponse(Stream stream, CancellationToken token)
    {
        const int limit = 8192;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(limit);
        try
        {
            int offset = 0;
            while (offset < limit)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(offset, limit - offset), token);
                if (read == 0) throw new IOException("The scanner closed its connection without a complete response.");
                int end = Array.IndexOf(buffer, (byte)0, offset, read);
                if (end >= 0) return Encoding.UTF8.GetString(buffer, 0, end);
                offset += read;
            }
            throw new InvalidDataException("The scanner response exceeded its limit.");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    public static HealthResponse ParseVersion(string version, DateTimeOffset now, TimeSpan maximumAge, DateTimeOffset? lastUpdate)
    {
        ReadOnlySpan<char> text = version;
        Span<Range> parts = stackalloc Range[4];
        if (text.Split(parts, '/') != 3 || !text[parts[0]].StartsWith("ClamAV ", StringComparison.Ordinal) ||
            !long.TryParse(text[parts[1]], CultureInfo.InvariantCulture, out _) ||
            !DateTimeOffset.TryParseExact(text[parts[2]].Trim(), _dateFormats,
                CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset date))
            return new(false, LastUpdateAt: lastUpdate);
        TimeSpan age = now - date;
        return new(age >= TimeSpan.FromMinutes(-5) && age <= maximumAge, version[parts[0]], version[parts[1]], date, lastUpdate);
    }

    public static VirusScanResponse Parse(string response)
    {
        if (response == "stream: OK") return new(true, null, "ClamAV");
        if (response.AsSpan().ContainsAny('\n', '\r') || !response.StartsWith("stream: ", StringComparison.Ordinal) || !response.EndsWith(" FOUND", StringComparison.Ordinal))
            return new(false, null, "ClamAV") { Verdict = ScanVerdict.Error.Value, Reason = ScanReason.EngineError.Value };
        string signature = response[8..^6];
        if (string.IsNullOrWhiteSpace(signature))
            return new(false, null, "ClamAV") { Verdict = ScanVerdict.Error.Value, Reason = ScanReason.EngineError.Value };
        string? reason = signature.StartsWith("Heuristics.Limits.Exceeded", StringComparison.Ordinal) ? ScanReason.InspectionLimit.Value :
            signature.StartsWith("Heuristics.Encrypted", StringComparison.Ordinal) ? ScanReason.Encrypted.Value :
            signature.StartsWith("Heuristics.Broken", StringComparison.Ordinal) ? ScanReason.Unsupported.Value : null;
        return new(false, signature, "ClamAV")
        {
            Verdict = reason is null ? ScanVerdict.Infected.Value : ScanVerdict.Inconclusive.Value,
            Reason = reason ?? ScanReason.ThreatDetected.Value
        };
    }
}
