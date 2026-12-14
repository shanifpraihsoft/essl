// Cloudflare Worker: eSSL ADMS receiver
// Forwards punches to your backend. Fingerprint data is never read, logged or stored.

const IST = "+05:30";
const CHUNK = 500;

const text = (body, status = 200) =>
    new Response(body, { status, headers: { "Content-Type": "text/plain" } });

export default {
    async fetch(request, env) {
        const url = new URL(request.url);
        const path = url.pathname.toLowerCase().replace(/\.aspx$/, "");
        const sn = url.searchParams.get("SN");

        if (path === "/") return text("ADMS receiver online");
        if (!path.startsWith("/iclock/")) return text("Not Found", 404);

        // Only our own device is accepted. If DEVICE_SN is not set, nothing is accepted.
        if (!env.DEVICE_SN || sn !== env.DEVICE_SN) return text("Forbidden", 403);

        // Handshake: the device asks for its settings
        if (path === "/iclock/cdata" && request.method === "GET") {
            return text(
                "GET OPTION FROM: " + sn +
                "\nStamp=9999\nOpStamp=9999\nErrorDelay=30\nDelay=10\nTransInterval=1" +
                "\nTransFlag=1111000000\nRealtime=1\nEncrypt=0\n"
            );
        }

        // Data upload
        if (path === "/iclock/cdata" && request.method === "POST") {
            const table = url.searchParams.get("table");

            // Only attendance punches are read. OPERLOG (fingerprint templates)
            // is acknowledged without reading the body.
            if (table !== "ATTLOG") return text("OK");

            const raw = await request.text();
            const punches = [];
            for (const line of raw.trim().split("\n")) {
                const [pin, time, state, verify] = line.trim().split("\t");
                if (!pin || !time) continue;
                punches.push({
                    emp_code: pin,
                    punched_at: time.replace(" ", "T") + IST,
                    state: Number(state),
                    verify: Number(verify),
                });
            }
            if (punches.length === 0) return text("OK");

            // No backend configured yet: refuse, so the device keeps its punches and retries.
            if (!env.API_URL || !env.API_KEY) {
                console.log("punches received:", punches.length, "(not forwarded: API_URL/API_KEY not set)");
                return text("Backend not configured", 503);
            }

            try {
                for (let i = 0; i < punches.length; i += CHUNK) {
                    const res = await fetch(env.API_URL, {
                        method: "POST",
                        headers: { "Content-Type": "application/json", "x-api-key": env.API_KEY },
                        body: JSON.stringify({ device_sn: sn, punches: punches.slice(i, i + CHUNK) }),
                    });
                    if (!res.ok) {
                        console.log("backend rejected:", res.status);
                        return text("Backend error", 502);
                    }
                }
            } catch (e) {
                console.log("backend unreachable:", String(e));
                return text("Backend unreachable", 502);
            }

            console.log("forwarded punches:", punches.length);
            return text("OK");
        }

        // Polling and command results
        return text("OK");
    },
};