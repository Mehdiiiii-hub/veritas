using System.Net;
using System.Net.Http.Json;

namespace Veritas.Scanner;

internal sealed class PanelException(string message) : Exception(message);

/// <summary>HTTP client for the scanner side of the panel API.</summary>
internal sealed class PanelClient : IDisposable
{
    private readonly HttpClient _http;

    public PanelClient(Uri panel)
    {
        var baseUri = new Uri(panel.ToString().TrimEnd('/') + "/");
        _http = new HttpClient { BaseAddress = baseUri, Timeout = TimeSpan.FromSeconds(60) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd($"Veritas/{Program.Version}");
    }

    public async Task<ScanConfig> GetConfigAsync(string pin)
    {
        HttpResponseMessage response;
        try { response = await _http.GetAsync($"api/client/{Uri.EscapeDataString(pin)}/config"); }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
        {
            throw new PanelException($"Impossible de joindre le panel ({e.Message}).");
        }
        using (response)
        {
            if (response.StatusCode == HttpStatusCode.NotFound) throw new PanelException("PIN invalide, expiré ou déjà utilisé.");
            if (response.StatusCode == HttpStatusCode.TooManyRequests) throw new PanelException("Trop de tentatives, réessaie dans une minute.");
            if (!response.IsSuccessStatusCode) throw new PanelException($"Le panel a répondu {(int)response.StatusCode}.");
            return await response.Content.ReadFromJsonAsync(Json.Config)
                   ?? throw new PanelException("Réponse vide du panel.");
        }
    }

    /// <summary>Uploads the report, retrying on network errors. Returns false if every attempt failed.</summary>
    public async Task<bool> SendReportAsync(string pin, ScanReport report, Action<string> log)
    {
        for (int attempt = 1; attempt <= 3; attempt++)
        {
            try
            {
                using var response = await _http.PostAsJsonAsync($"api/client/{Uri.EscapeDataString(pin)}/results", report, Json.Report);
                if (response.IsSuccessStatusCode) return true;
                if (response.StatusCode == HttpStatusCode.NotFound)
                {
                    log("Le PIN a expiré pendant le scan.");
                    return false;
                }
                log($"Le panel a répondu {(int)response.StatusCode}.");
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
            {
                log($"Envoi impossible ({e.Message}).");
            }
            if (attempt < 3) await Task.Delay(TimeSpan.FromSeconds(2 * attempt));
        }
        return false;
    }

    public void Dispose() => _http.Dispose();
}
