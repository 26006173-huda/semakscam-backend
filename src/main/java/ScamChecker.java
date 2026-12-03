import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

public class ScamChecker {

    // Each rule: regex (case-insensitive), points, plain-language reason
    record Rule(Pattern pattern, int points, String reason) {}

    static final List<Rule> RULES = List.of(
        new Rule(Pattern.compile("(?i)\\b(winner|won|congratulations|lucky draw|you have been selected|lottery|jackpot)\\b"), 30,
            "Claims you won a prize or were specially selected — classic lottery/prize scam."),
        new Rule(Pattern.compile("(?i)\\b(urgent|immediately|act now|expires? (today|soon|within)|final (warning|notice)|last chance|within \\d+ (hours?|minutes?))\\b"), 20,
            "Artificial urgency to pressure you into acting before you think."),
        new Rule(Pattern.compile("(?i)\\b(gift card|itunes card|steam card|google play card|crypto|bitcoin|wire transfer|western union|zelle|cash app)\\b"), 35,
            "Asks for payment via gift cards, crypto, or wire transfer — legitimate companies never do this."),
        new Rule(Pattern.compile("(?i)\\b(verify|confirm|update|unlock|restore|suspend(ed)?|limited|blocked|frozen)\\b.{0,40}\\b(account|bank|card|wallet|login|password|ssn|social security)\\b"), 30,
            "Wants you to 'verify' or 'unlock' a financial account — a hallmark of phishing."),
        new Rule(Pattern.compile("(?i)https?://[^\\s]*\\.(tk|ml|ga|cf|gq|xyz|top|click|link|info)\\b|\\b(bit\\.ly|tinyurl\\.com|cutt\\.ly|t\\.co|is\\.gd|goo\\.gl|ow\\.ly)\\b"), 25,
            "Contains a shortened or suspicious-domain link that may hide the real destination."),
        new Rule(Pattern.compile("(?i)\\b(your (bank|account) (has been|will be)|irs|tax refund|customs|package (delivery|held)|dhl|fedex|usps| parcel)\\b"), 15,
            "Impersonates a bank, government agency, or delivery service."),
        new Rule(Pattern.compile("(?i)\\b(otp|one[- ]time (code|password)|pin|verification code|send (me )?the code|code sent to you)\\b"), 30,
            "Asks for an OTP or verification code — no real service ever asks for this."),
        new Rule(Pattern.compile("(?i)\\b(i am|im) (a )?(doctor|prince|general|attorney|lawyer|engineer).{0,80}(widow|inherit|fund|money|estate|deposit)\\b|\\b(dear (friend|beneficiary|customer|sir/madam))\\b"), 20,
            "Generic greeting or inheritance/advance-fee story ('Dear beneficiary', a stranger's fortune)."),
        new Rule(Pattern.compile("(?i)\\b(work from home|easy money|earn \\$?\\d+|make \\$?\\d+ (per|a) (day|week)|investment opportunity|double your|guaranteed (profit|return))\\b"), 25,
            "Promises easy money or guaranteed returns — if it sounds too good to be true, it is."),
        new Rule(Pattern.compile("(?i)\\b(click (the )?(link|here) below|click this link|tap (this|the) link|log ?in (via|through) (the )?link)\\b"), 15,
            "Pressures you to click a link instead of visiting the official site yourself."),
        new Rule(Pattern.compile("(?i)\\b(mom|dad|son|daughter|brother|sister|grandma|grandpa|husband|wife),? this is (my )?new (number|phone)\\b|\\bstolen phone\\b"), 20,
            "'New number' family impersonation scam."),
        new Rule(Pattern.compile("([A-Z]){5,}(!{2,})"), 10,
            "ALL-CAPS shouting with multiple exclamation marks, typical of spam."),
        new Rule(Pattern.compile("(?i)(free \\$|\\$\\d{3,}[,\\d]* ?(usd|dollars)|\\d{3,}\\s?% ?(off|bonus|discount))"), 15,
            "Unrealistic amounts of money or discounts.")
    );

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);
        server.createContext("/", ScamChecker::handleHome);
        server.createContext("/check", ScamChecker::handleCheck);
        server.setExecutor(null);
        server.start();
        System.out.println("Scam Messenger Checker running at http://localhost:8080");
    }

    static void handleHome(com.sun.net.httpserver.HttpExchange ex) throws IOException {
        byte[] body = PAGE.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        ex.sendResponseHeaders(200, body.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(body); }
    }

    static void handleCheck(com.sun.net.httpserver.HttpExchange ex) throws IOException {
        if (!"POST".equals(ex.getRequestMethod())) {
            ex.sendResponseHeaders(405, -1);
            return;
        }
        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        String message = "";
        for (String pair : body.split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv.length == 2 && kv[0].equals("message")) {
                message = URLDecoder.decode(kv[1].replace('+', ' '), StandardCharsets.UTF_8);
            }
        }

        List<String> reasons = new ArrayList<>();
        int score = 0;
        String lower = message.toLowerCase(Locale.ROOT);
        for (Rule r : RULES) {
            if (r.pattern().matcher(message).find()) {
                score += r.points();
                reasons.add(r.reason());
            }
        }
        // very short suspicious message bonus
        if (score > 0 && message.length() < 60 && !lower.isBlank()) score += 5;

        String verdict;
        if (score >= 60)      verdict = "HIGH RISK — almost certainly a scam. Do not reply, click links, or send money.";
        else if (score >= 30) verdict = "SUSPICIOUS — likely a scam. Be very cautious.";
        else if (score >= 15) verdict = "CAUTION — some warning signs found.";
        else if (lower.isBlank()) verdict = "Please enter a message to check.";
        else                  verdict = "LOW RISK — no strong scam signs detected. Stay alert anyway.";

        StringBuilder json = new StringBuilder("{\"score\":").append(Math.min(score, 100))
            .append(",\"verdict\":").append(q(verdict)).append(",\"reasons\":[");
        for (int i = 0; i < reasons.size(); i++) {
            if (i > 0) json.append(',');
            json.append(q(reasons.get(i)));
        }
        json.append("]}");

        byte[] out = json.toString().getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(200, out.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(out); }
    }

    static String q(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    static final String PAGE = """
        <!DOCTYPE html>
        <html lang="en">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Scam Messenger Checker</title>
        <style>
          * { box-sizing: border-box; }
          body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0;
                 margin: 0; display: flex; justify-content: center; padding: 40px 16px; }
          .card { background: #1e293b; border-radius: 12px; padding: 32px; max-width: 640px; width: 100%;
                  box-shadow: 0 10px 30px rgba(0,0,0,.4); }
          h1 { margin: 0 0 4px; font-size: 1.6rem; }
          p.sub { color: #94a3b8; margin-top: 0; }
          textarea { width: 100%; min-height: 140px; background: #0f172a; color: #e2e8f0;
                     border: 1px solid #334155; border-radius: 8px; padding: 12px; font-size: 1rem; resize: vertical; }
          button { margin-top: 12px; background: #3b82f6; color: white; border: none; border-radius: 8px;
                   padding: 12px 24px; font-size: 1rem; cursor: pointer; }
          button:hover { background: #2563eb; }
          #result { margin-top: 24px; display: none; }
          .meter { height: 14px; background: #334155; border-radius: 7px; overflow: hidden; }
          .meter > div { height: 100%; transition: width .4s; }
          .verdict { font-size: 1.15rem; font-weight: 600; margin: 12px 0; }
          ul { padding-left: 20px; color: #fbbf24; }
          ul li { margin-bottom: 6px; }
          .safe { color: #4ade80; } .warn { color: #fbbf24; } .danger { color: #f87171; }
          .tip { margin-top: 24px; font-size: .85rem; color: #64748b; border-top: 1px solid #334155; padding-top: 12px; }
        </style>
        </head>
        <body>
        <div class="card">
          <h1>🛡️ Scam Messenger Checker</h1>
          <p class="sub">Paste a suspicious message (SMS, WhatsApp, email...) and check it for scam signals.</p>
          <textarea id="msg" placeholder="e.g. Congratulations! You won a $5000 prize. Click this link within 24 hours to claim..."></textarea>
          <button onclick="check()">Check message</button>
          <div id="result">
            <div class="meter"><div id="bar"></div></div>
            <div class="verdict" id="verdict"></div>
            <ul id="reasons"></ul>
          </div>
          <div class="tip">This is a simple heuristic tool, not perfect. When in doubt, contact the company directly
          through their official website — never through links in the message.</div>
        </div>
        <script>
        async function check() {
          const res = await fetch('/check', { method: 'POST', body: new URLSearchParams({ message: document.getElementById('msg').value }) });
          const r = await res.json();
          const result = document.getElementById('result');
          const bar = document.getElementById('bar');
          const verdict = document.getElementById('verdict');
          bar.style.width = r.score + '%';
          let cls = 'safe';
          if (r.score >= 60) cls = 'danger'; else if (r.score >= 30) cls = 'warn';
          bar.style.background = cls === 'danger' ? '#ef4444' : cls === 'warn' ? '#f59e0b' : '#22c55e';
          verdict.className = 'verdict ' + cls;
          verdict.textContent = 'Risk score: ' + r.score + '/100 — ' + r.verdict;
          const ul = document.getElementById('reasons');
          ul.innerHTML = '';
          r.reasons.forEach(x => { const li = document.createElement('li'); li.textContent = x; ul.appendChild(li); });
          result.style.display = 'block';
        }
        </script>
        </body>
        </html>
        """;
}
