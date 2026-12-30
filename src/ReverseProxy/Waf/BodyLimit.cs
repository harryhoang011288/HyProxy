using System.Buffers;
using Microsoft.AspNetCore.Http;

namespace ReverseProxy.Waf;

/// <summary>Preflight only an unknown-length upload under a blocking size limit.</summary>
internal static class BodyLimit
{
    public static async Task<bool> ExceededAsync(HttpRequest request, int limit, int idleSeconds, CancellationToken aborted)
    {
        // Read at most one byte past the limit, above ByteCounter. Replaying the buffered body to
        // YARP then counts no additional bytes. ASP.NET disposes the buffer at request completion.
        var remaining = limit + 1;
        request.EnableBuffering(bufferThreshold: Math.Min(64 * 1024, remaining), bufferLimit: remaining);
        using var idle = CancellationTokenSource.CreateLinkedTokenSource(aborted);
        var buffer = ArrayPool<byte>.Shared.Rent(Math.Min(32 * 1024, remaining));
        try
        {
            while (remaining > 0)
            {
                idle.CancelAfter(TimeSpan.FromSeconds(idleSeconds));
                var read = await request.Body.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, remaining)), idle.Token);
                if (read == 0)
                {
                    request.Body.Position = 0;
                    return false;
                }

                remaining -= read;
            }

            return true;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }
}
