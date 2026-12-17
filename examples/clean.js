const ALLOWED = new Set(["app.example.com"]);
const host = req.headers.host;
if (!ALLOWED.has(host)) throw new Error("bad host");
const origin = "https://" + host;
