```javascript
const express = require("express");

const app = express();

// Accept text and raw request bodies
app.use(express.text({
    type: "*/*",
    limit: "5mb"
}));

// Health check
app.get("/", (req, res) => {
    res.status(200).send("eSSL Render Middleware is ONLINE");
});

app.get("/health", (req, res) => {
    res.json({
        status: "ONLINE",
        service: "eSSL Connectivity Test",
        timestamp: new Date().toISOString()
    });
});

// eSSL ADMS attendance receiver
app.all("/iclock/cdata", (req, res) => {
    console.log("========== ESSL REQUEST ==========");

    console.log("Method:", req.method);
    console.log("URL:", req.originalUrl);
    console.log("Device Serial:", req.query.SN);
    console.log("Table:", req.query.table);
    console.log("Headers:", req.headers);
    console.log("Body:", req.body);

    console.log("==================================");

    res.status(200).send("OK");
});

// Device polling
app.all("/iclock/getrequest", (req, res) => {
    console.log("Device polling:", req.originalUrl);

    res.status(200).send("OK");
});

// Device commands
app.all("/iclock/devicecmd", (req, res) => {
    console.log("Device command:", req.originalUrl);

    res.status(200).send("OK");
});

// Catch other requests
app.use((req, res) => {
    console.log("Other request:", req.method, req.originalUrl);
    res.status(404).send("Not Found");
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
    console.log(`eSSL middleware running on port ${PORT}`);
});
```