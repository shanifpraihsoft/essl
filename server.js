const express = require("express");
const app = express();

const ALLOWED_SN = process.env.DEVICE_SN || "NFZ8263601008";

app.use(express.text({ type: "*/*", limit: "5mb" }));

// Short log line only. Never log the body (it can contain fingerprint data).
app.use((req, res, next) => {
    console.log(new Date().toISOString(), req.method, req.path, "SN=" + req.query.SN, req.query.table || "");
    next();
});

app.get("/", (req, res) => res.send("ADMS receiver online"));

// Only accept our own device
app.use("/iclock", (req, res, next) => {
    if (req.query.SN !== ALLOWED_SN) return res.status(403).send("Forbidden");
    next();
});

// Handshake (device asks for settings)
app.get(["/iclock/cdata", "/iclock/cdata.aspx"], (req, res) => {
    res.send(
        "GET OPTION FROM: " + req.query.SN +
        "\nStamp=9999\nOpStamp=9999\nErrorDelay=30\nDelay=10\nTransInterval=1" +
        "\nTransFlag=1111000000\nRealtime=1\nEncrypt=0\n"
    );
});

// Data upload
app.post(["/iclock/cdata", "/iclock/cdata.aspx"], (req, res) => {
    if (req.query.table === "ATTLOG") {
        const lines = String(req.body || "").trim().split("\n");
        let count = 0;
        for (const line of lines) {
            const [pin, time, status, verify] = line.trim().split("\t");
            if (!pin || !time) continue;
            count++;
            // TODO: forward { emp_code: pin, punched_at: time + "+05:30", state: status, verify } to your backend API
            console.log("  punch:", pin, time, "state=" + status, "verify=" + verify);
        }
        console.log("  total punches in this upload:", count);
    }
    // OPERLOG and everything else (fingerprint data) is deliberately ignored
    res.send("OK");
});

// Device polling and command results
app.all(["/iclock/getrequest", "/iclock/getrequest.aspx", "/iclock/devicecmd", "/iclock/devicecmd.aspx"], (req, res) => {
    res.send("OK");
});

app.use((req, res) => res.status(404).send("Not Found"));

const PORT = process.env.PORT || 8081;
app.listen(PORT, "0.0.0.0", () => console.log("ADMS receiver running on port " + PORT));