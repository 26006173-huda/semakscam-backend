package com.scamchecker;

import com.scamchecker.RuleFileException;
import com.scamchecker.RuleLoader;
import com.scamchecker.LengthRule;
import com.scamchecker.MessageTooLongException;
import com.scamchecker.EmptyMessageException;
import com.scamchecker.DetectionRule;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

/**
 * Scam Messenger Checker — main application class.
 * Serves the web page at http://localhost:8080 and a POST /check JSON API.
 *
 * Requirements demonstrated:
 *  - plain arrays with counters (RuleLoader, HistoryStore, matched-reason arrays here)
 *  - inheritance + polymorphism (DetectionRule -> KeywordRule / LinkRule / LengthRule)
 *  - custom exceptions (EmptyMessageException, MessageTooLongException, RuleFileException)
 *  - file I/O (rules.txt loaded at startup, history.txt appended per check and reloaded)
 */
public class ScamChecker {

    public static final int MAX_MESSAGE_LENGTH = 5000;
    public static final int MAX_SCORE = 100;
    private static final String RULES_FILE = "rules.txt";
    private static final String HISTORY_FILE = "history.txt";
    private static final int SHORT_BONUS = 5;

    private static final RuleLoader ruleLoader = new RuleLoader();
    private static final HistoryStore history = new HistoryStore();

    public static void main(String[] args) throws IOException {
        loadRules();
        history.load(HISTORY_FILE); // restore previous checks on restart
        System.out.println("Loaded " + ruleLoader.getRuleCount() + " rules and "
                + history.getEntryCount() + " previous check(s).");

        HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);
        server.createContext("/", ScamChecker::handleHome);
        server.createContext("/check", ScamChecker::handleCheck);
        server.setExecutor(null);
        server.start();
        System.out.println("Scam Messenger Checker running at http://localhost:8080");
    }

    /** Loads rules.txt; falls back to built-in defaults if the file is bad. */
    private static void loadRules() {
        try {
            ruleLoader.load(RULES_FILE);
        } catch (RuleFileException e) {
            System.out.println("Warning: " + e.getMessage() + " — using built-in default rules.");
            loadDefaultRules();
        }
    }

    /** Same rules as rules.txt, hard-coded as a fallback (also used on first run). */
    private static void loadDefaultRules() {
        String[][] defaults = {
            {"30", "KEYWORD", "(?i)\\b(winner|won|congratulations|lucky draw|you have been selected|lottery|jackpot)\\b",
             "Claims you won a prize or were specially selected — classic lottery/prize scam."},
            {"20", "KEYWORD", "(?i)\\b(urgent|immediately|act now|expires? (today|soon|within)|final (warning|notice)|last chance|within \\d+ (hours?|minutes?))\\b",
             "Artificial urgency to pressure you into acting before you think."},
            {"35", "KEYWORD", "(?i)\\b(gift card|itunes card|steam card|google play card|crypto|bitcoin|wire transfer|western union|zelle|cash app)\\b",
             "Asks for payment via gift cards, crypto, or wire transfer — legitimate companies never do this."},
            {"30", "KEYWORD", "(?i)\\b(verify|confirm|update|unlock|restore|suspend(ed)?|limited|blocked|frozen)\\b.{0,40}\\b(account|bank|card|wallet|login|password|ssn|social security)\\b",
             "Wants you to 'verify' or 'unlock' a financial account — a hallmark of phishing."},
            {"25", "LINK", "(?i)https?://[^\\s]*\\.(tk|ml|ga|cf|gq|xyz|top|click|link|info)\\b|\\b(bit\\.ly|tinyurl\\.com|cutt\\.ly|t\\.co|is\\.gd|goo\\.gl|ow\\.ly)\\b",
             "Contains a shortened or suspicious-domain link that may hide the real destination."},
            {"15", "KEYWORD", "(?i)\\b(your (bank|account) (has been|will be)|irs|tax refund|customs|package (delivery|held)|dhl|fedex|usps| parcel)\\b",
             "Impersonates a bank, government agency, or delivery service."},
            {"30", "KEYWORD", "(?i)\\b(otp|one[- ]time (code|password)|pin|verification code|send (me )?the code|code sent to you)\\b",
             "Asks for an OTP or verification code — no real service ever asks for this."},
            {"20", "KEYWORD", "(?i)\\b(i am|im) (a )?(doctor|prince|general|attorney|lawyer|engineer).{0,80}(widow|inherit|fund|money|estate|deposit)\\b|\\b(dear (friend|beneficiary|customer|sir/madam))\\b",
             "Generic greeting or inheritance/advance-fee story ('Dear beneficiary', a stranger's fortune)."},
            {"25", "KEYWORD", "(?i)\\b(work from home|easy money|earn \\$?\\d+|make \\$?\\d+ (per|a) (day|week)|investment opportunity|double your|guaranteed (profit|return))\\b",
             "Promises easy money or guaranteed returns — if it sounds too good to be true, it is."},
            {"15", "KEYWORD", "(?i)\\b(click (the )?(link|here) below|click this link|tap (this|the) link|log ?in (via|through) (the )?link)\\b",
             "Pressures you to click a link instead of visiting the official site yourself."},
            {"20", "KEYWORD", "(?i)\\b(sex(y|ual)? (single|chat|date)s?|horny|hot girls? near you|hookup)\\b",
             "Adult-content bait, often leading to payment or malware."},
            {"20", "KEYWORD", "(?i)\\b(mom|dad|son|daughter|brother|sister|grandma|grandpa|husband|wife),? this is (my )?new (number|phone)\\b|\\bstolen phone\\b",
             "'New number' family impersonation scam."},
            {"10", "KEYWORD", "([A-Z]){5,}(!{2,})",
             "ALL-CAPS shouting with multiple exclamation marks, typical of spam."},
            {"15", "KEYWORD", "(?i)(free \\$|\\$\\d{3,}[,\\d]* ?(usd|dollars)|\\d{3,}\\s?% ?(off|bonus|discount))",
             "Unrealistic amounts of money or discounts."},
        };
        for (String[] d : defaults) {
            ruleLoader.addRule(d[1], d[2], Integer.parseInt(d[0]), d[3]);
        }
    }

    // ------------------------------------------------------------------
    // Scoring engine
    // ------------------------------------------------------------------

    /** Result of one analysis, kept as plain arrays with a counter. */
    static final class AnalysisResult {
        final int score;
        final String verdict;
        final String[] reasons = new String[RuleLoader.MAX_RULES + 1];
        final int reasonCount;

        AnalysisResult(int score, String verdict, String[] reasons, int reasonCount) {
            this.score = score;
            this.verdict = verdict;
            System.arraycopy(reasons, 0, this.reasons, 0, reasonCount);
            this.reasonCount = reasonCount;
        }
    }

    /**
     * Core business logic: runs every rule polymorphically and applies the
     * verdict bands and the short-message bonus.
     */
    static AnalysisResult analyzeMessage(String message) {
        DetectionRule[] rules = ruleLoader.getRules();
        int count = ruleLoader.getRuleCount();

        String[] tempReasons = new String[RuleLoader.MAX_RULES + 1];
        int reasonCount = 0;
        int score = 0;
        boolean anyTriggered = false;
        LengthRule lengthRule = null;

        // polymorphic dispatch: one loop, different analyze() per subclass
        for (int i = 0; i < count; i++) {
            DetectionRule rule = rules[i];
            if (rule instanceof LengthRule) {
                lengthRule = (LengthRule) rule; // handled after the main loop
                continue;
            }
            int pts = rule.analyze(message);
            if (pts > 0) {
                anyTriggered = true;
                score += pts;
                tempReasons[reasonCount++] = rule.getReason();
            }
        }

        // short-message bonus (business rule: brief scam texts get +5)
        if (lengthRule != null && lengthRule.isEligible(message, anyTriggered)) {
            score += lengthRule.getPoints();
            tempReasons[reasonCount++] = lengthRule.getReason();
        }

        if (score > MAX_SCORE) {
            score = MAX_SCORE; // business rule: capped at 100
        }
        return new AnalysisResult(score, verdictFor(message, score), tempReasons, reasonCount);
    }

    /** Verdict bands: 60+ HIGH RISK, 30–59 SUSPICIOUS, 15–29 CAUTION, else LOW RISK. */
    static String verdictFor(String message, int score) {
        if (message.isBlank()) {
            return "Please enter a message to check.";
        }
        if (score >= 60) return "HIGH RISK — almost certainly a scam. Do not reply, click links, or send money.";
        if (score >= 30) return "SUSPICIOUS — likely a scam. Be very cautious.";
        if (score >= 15) return "CAUTION — some warning signs found.";
        return "LOW RISK — no strong scam signs detected. Stay alert anyway.";
    }

    /**
     * Validates the message, throwing the custom exceptions, then analyzes it
     * and appends the result to history.txt.
     */
    static AnalysisResult checkAndRecord(String message)
            throws EmptyMessageException, MessageTooLongException {
        if (message == null || message.isBlank()) {
            throw new EmptyMessageException();
        }
        if (message.length() > MAX_MESSAGE_LENGTH) {
            throw new MessageTooLongException(message.length(), MAX_MESSAGE_LENGTH);
        }
        AnalysisResult result = analyzeMessage(message);
        history.save(result.score, result.verdict, message, HISTORY_FILE);
        return result;
    }

    // ------------------------------------------------------------------
    // HTTP layer
    // ------------------------------------------------------------------

    static void handleHome(HttpExchange ex) throws IOException {
        byte[] body = PAGE.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        ex.sendResponseHeaders(200, body.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(body); }
    }

    static void handleCheck(HttpExchange ex) throws IOException {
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

        String json;
        try {
            AnalysisResult r = checkAndRecord(message);
            StringBuilder sb = new StringBuilder("{\"score\":").append(r.score)
                    .append(",\"verdict\":").append(q(r.verdict)).append(",\"reasons\":[");
            for (int i = 0; i < r.reasonCount; i++) {
                if (i > 0) sb.append(',');
                sb.append(q(r.reasons[i]));
            }
            sb.append("]}");
            json = sb.toString();
        } catch (EmptyMessageException | MessageTooLongException e) {
            // custom exceptions become JSON errors the web page displays
            json = "{\"score\":-1,\"verdict\":" + q(e.getMessage()) + ",\"reasons\":[]}";
        }

        byte[] out = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(200, out.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(out); }
    }

    /** Escapes a string for safe JSON output. */
    static String q(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    // ------------------------------------------------------------------
    // Frontend page (HTML/CSS/JS)
    // ------------------------------------------------------------------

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
          if (r.score < 0) {                       // error from a custom exception
            bar.style.width = '0%';
            verdict.className = 'verdict warn';
            verdict.textContent = r.verdict;
            document.getElementById('reasons').innerHTML = '';
            result.style.display = 'block';
            return;
          }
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
