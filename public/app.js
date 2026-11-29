document.getElementById("year").textContent = new Date().getFullYear();

const config = window.KACHELY_CONFIG || { channel: "kachelytv", parent: location.hostname };
const player = document.getElementById("twitch-player");
const channel = encodeURIComponent(config.channel || "kachelytv");
const parent = encodeURIComponent(config.parent || location.hostname);
player.src = `https://player.twitch.tv/?channel=${channel}&parent=${parent}&muted=true`;
document.getElementById("twitch-link").href = `https://www.twitch.tv/${channel}`;