import type { GeoInfo, ProcessInfo } from '../types/ipc';
function location(
  countryCode: string,
  countryName: string,
  city: string,
  latitude: number,
  longitude: number,
  org: string,
): GeoInfo {
  return { countryCode, countryName, city, latitude, longitude, org, asn: null };
}
const places = [
  location('DE', 'Germany', 'Frankfurt', 50.11, 8.68, 'Amazon Web Services'),
  location('US', 'United States', 'Ashburn', 39.04, -77.49, 'Amazon Web Services'),
  location('IE', 'Ireland', 'Dublin', 53.35, -6.26, 'Microsoft'),
  location('SG', 'Singapore', 'Singapore', 1.35, 103.82, 'Google'),
  location('JP', 'Japan', 'Tokyo', 35.68, 139.69, 'Akamai'),
  location('NL', 'Netherlands', 'Amsterdam', 52.37, 4.9, 'Cloudflare'),
  location('CH', 'Switzerland', 'Zurich', 47.38, 8.54, 'Google'),
  location('RU', 'Russia', 'Moscow', 55.76, 37.62, 'Example Hosting'),
  location('US', 'United States', 'San Jose', 37.34, -121.89, 'Fastly'),
  location('AU', 'Australia', 'Sydney', -33.87, 151.21, 'Cloudflare'),
  location('BR', 'Brazil', 'São Paulo', -23.55, -46.63, 'Google'),
  location('ZA', 'South Africa', 'Cape Town', -33.92, 18.42, 'Amazon Web Services'),
  location('CA', 'Canada', 'Montreal', 45.5, -73.56, 'Microsoft'),
];
function app(name: string, folder: string, publisher: string | null, pid: number): ProcessInfo {
  return {
    name,
    pid,
    exePath: 'C:\\' + folder + '\\' + name,
    publisher,
    isSigned: !!publisher,
    iconBase64: null,
  };
}
const local = 'Users\\Alex\\AppData\\Local\\';
const apps = [
  app('chrome.exe', 'Program Files\\Google\\Chrome\\Application', 'Google LLC', 12704),
  app('Code.exe', local + 'Programs\\Microsoft VS Code', 'Microsoft Corporation', 8136),
  app('Discord.exe', local + 'Discord\\app-1.0.9189', 'Discord Inc.', 4624),
  app('steam.exe', 'Program Files (x86)\\Steam', 'Valve Corp.', 9132),
  app('svchost.exe', 'Windows\\System32', 'Microsoft Windows', 1412),
  app('Spotify.exe', 'Users\\Alex\\AppData\\Roaming\\Spotify', 'Spotify AB', 6672),
  app('ollama.exe', local + 'Programs\\Ollama', 'Ollama Inc.', 8848),
  app('OneDrive.exe', 'Program Files\\Microsoft OneDrive', 'Microsoft Corporation', 11228),
  app('suspicious-updater.exe', local + 'Temp', null, 13668),
];
function route(
  process: number,
  location: number,
  domain: string | null,
  remoteIp: string,
  weight: number,
  remotePort = 443,
  udp = false,
) {
  return {
    process: apps[process],
    geo: places[location],
    domain,
    remoteIp,
    remotePort,
    protocol: udp ? ('udp' as const) : ('tcp' as const),
    weight,
  };
}
export const routes = [
  route(0, 6, 'www.google.com', '142.250.185.68', 10, 443, true),
  route(1, 1, 'api.github.com', '140.82.114.6', 10),
  route(2, 5, 'cdn.discordapp.com', '162.159.135.233', 9),
  route(3, 4, 'cdn.steamstatic.com', '23.32.5.68', 11),
  route(4, 2, 'telemetry.microsoft.com', '20.42.73.25', 1),
  route(5, 8, 'audio-fa.scdn.co', '151.101.2.248', 8),
  route(6, 1, 'registry.ollama.ai', '104.21.89.33', 3),
  route(7, 2, 'api.onedrive.com', '13.107.42.12', 5),
  route(8, 7, 'update-mirror.example', '203.0.113.85', 1, 8443),
  route(0, 3, 'rr3.googlevideo.com', '172.217.194.14', 13, 443, true),
  route(1, 0, 's3.eu-central-1.amazonaws.com', '52.219.46.38', 5),
  route(4, 9, null, '1.1.1.1', 1, 53, true),
  route(0, 10, 'maps.googleapis.com', '142.250.79.10', 3),
  route(1, 11, 's3.af-south-1.amazonaws.com', '3.5.234.1', 1),
  route(7, 12, 'graph.microsoft.com', '20.190.144.5', 2),
  route(3, 5, 'store.steampowered.com', '23.48.225.150', 4),
  route(2, 0, 'frankfurt.discord.media', '35.198.90.31', 2, 50020, true),
];
