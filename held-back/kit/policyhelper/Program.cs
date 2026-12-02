using System.Text.Json;
using Scheduling.Web.Models;
using Scheduling.Web.Services;

// Server-only helper for the web app. NEVER expose it over HTTP or let a user choose its policy.
// The web app decides (after authenticating a manager) which approved policy is passed on stdin.
try
{
    if (args is ["compare", var path])
    {
        Emit(ScheduleAnalysis.Compare(Read(path), SignificancePolicy.Proposed));
        return 0;
    }
    if (args is ["compare-approved", var approvedPath])
    {
        var policy = JsonSerializer.Deserialize<SignificancePolicy>(Console.OpenStandardInput(), Contracts.Json)
            ?? throw new InvalidDataException("An approved policy is required on stdin.");
        if (policy.Id <= 1 || string.IsNullOrWhiteSpace(policy.ApprovedBy) || policy.ApprovedAt is null)
            throw new InvalidDataException("An attributable approval (Id > 1, ApprovedBy and ApprovedAt) is required.");
        Emit(ScheduleAnalysis.Compare(Read(approvedPath), policy));
        return 0;
    }
    Console.Error.WriteLine("Usage: PolicyHelper compare <packet> | compare-approved <packet> (approved policy JSON on stdin)");
    return 2;
}
catch (Exception error) when (error is JsonException or InvalidDataException or IOException or UnauthorizedAccessException)
{
    Console.Error.WriteLine($"Comparison failed: {error.Message}");
    return 1;
}

static SchedulePacket Read(string path)
{
    var file = new FileInfo(path);
    if (file.Length is <= 0 or > 2 * 1024 * 1024)
        throw new InvalidDataException("Supply a nonempty packet no larger than 2 MiB.");
    return JsonSerializer.Deserialize<SchedulePacket>(File.ReadAllBytes(file.FullName), Contracts.Json)
        ?? throw new InvalidDataException("A packet object is required.");
}

static void Emit(ComparisonReport report) => Console.WriteLine(JsonSerializer.Serialize(report, Contracts.Json));
