# Hackathon Doc — Filled-In Content (paste into Google Doc)

> Each heading below matches a section in your report. All code requirements are
> now implemented and verified. Items still needing YOUR action are marked ✏️.

---

## Cover page

- **Project Title:** Scam Messenger Checker
- **Frontend tool:** HTML-CSS-JS
- (Track 7, Backend Java, date 10/12/2026 already filled)

---

## 1. Introduction

### 1.1 Project Overview

The Scam Messenger Checker is a web-based tool that helps everyday users judge
whether a message they received — via SMS, WhatsApp, Telegram, or email — shows
signs of being a scam. The user pastes a suspicious message into the website, and
the Java backend analyses the text against a set of detection rules loaded from
a data file (prize claims, urgency pressure, gift-card payment requests,
phishing keywords, and suspicious links). It returns a risk score from 0 to 100,
a colour-coded verdict (LOW RISK / CAUTION / SUSPICIOUS / HIGH RISK), and a
plain-language list of the warning signs detected. Every check is saved to a
history file, so past analyses survive a restart. The system is designed for the
general public, especially less tech-savvy users such as the elderly, who are
frequent targets of scam messages in Malaysia.

### 1.2 Objectives

- To build a simple tool that automatically detects common scam-message patterns
  in text received from messaging apps.
- To give users an easy-to-understand risk score and verdict instead of raw
  technical output.
- To educate users by explaining *why* a message is suspicious, so they learn to
  recognise scam tactics themselves.
- To practise connecting an HTML/CSS/JS frontend to a Java backend over HTTP.

### 1.3 Scope and User Roles

**Users:** The system has a single user role — a general user (anyone with a web
browser). There is no login or admin, by design: the tool must be usable by
anyone instantly.

**What the user can do:**
- Paste or type any message into the checker and submit it.
- View a risk score (0–100), a verdict, and a list of detected warning signs.
- Read the safety tips shown on the page.

**Main business rules of the system:**
1. Each detection rule carries a weighted score (5–35 points) depending on how
   strongly it indicates a scam.
2. The total score is capped at 100.
3. Verdicts are assigned by score bands: 60+ = HIGH RISK, 30–59 = SUSPICIOUS,
   15–29 = CAUTION, below 15 = LOW RISK.
4. Very short messages (< 60 characters) that trigger at least one rule get a
   +5 bonus, since short scam texts leave few other signals.
5. Empty or whitespace-only input is rejected with a custom exception
   (EmptyMessageException) and a friendly prompt.
6. Messages over 5000 characters are rejected with MessageTooLongException.
7. Every valid check is appended to history.txt; the history is reloaded on
   startup, so data persists between runs.

---

## 2. System Design

### 2.1 Class Diagram

✏️ Insert a UML class diagram image here (draw in diagrams.net, export PNG).
The hierarchy to draw:

```
                 DetectionRule (abstract)
                 - pattern: Pattern
                 - points: int
                 - reason: String
                 + analyze(String): int  {abstract}
                 + getPoints(): int
                 + getReason(): String
                 /                \
        KeywordRule            LinkRule            LengthRule
        + analyze()            + analyze()         + analyze()
        (match once,           (counts links,      (no regex; eligibility
         award points)          extra per link)     checked separately)

  ScamChecker (main) ----uses----> RuleLoader ----creates----> DetectionRule
  ScamChecker ----uses----> HistoryStore
  RuleLoader / ScamChecker throw ---> RuleFileException,
        EmptyMessageException, MessageTooLongException (extends Exception)
```

### 2.2 Class Descriptions

| Class Name | Type | Purpose / Responsibility |
|---|---|---|
| `DetectionRule` | Abstract class | Parent of all rules. Holds the compiled regex, the point weight and the human-readable reason. Declares the abstract `analyze(String)` method that each subclass implements differently, plus a shared `matches()` helper. |
| `KeywordRule` | Subclass of DetectionRule | Scam keyword matching: awards its full points once when the regex appears anywhere in the message (prize claims, urgency, gift cards, OTP requests, etc.). |
| `LinkRule` | Subclass of DetectionRule | URL analysis: counts how many suspicious/shortened links appear (up to 5) and awards its weight plus 5 extra points per additional link — heavier behaviour than a keyword match. |
| `LengthRule` | Subclass of DetectionRule | Demonstrates a rule that ignores the regex entirely: `isEligible()` awards the +5 short-message bonus only when the message is under 60 characters AND at least one other rule already triggered. |
| `RuleLoader` | Utility class | Reads `rules.txt` into a plain `DetectionRule[]` array with a counter. Parses each line (`POINTS|TYPE|REGEX|REASON`), acts as a polymorphic factory creating the right subclass per TYPE, and throws `RuleFileException` for a missing/malformed file. |
| `HistoryStore` | Utility class | File I/O for results. Appends each check to `history.txt` (`SCORE|VERDICT|MESSAGE`) and reloads it on startup into parallel plain arrays with a counter, restoring state after a restart. |
| `ScamChecker` | Main class | Entry point. Loads rules and history, starts the HTTP server on port 8080, serves the web page at `/`, validates input (throwing the custom exceptions), runs the scoring loop, applies business rules, and returns JSON. Also contains the built-in default rules used as a fallback if `rules.txt` is unreadable. |
| `EmptyMessageException` | Custom exception | Thrown when the submitted message is blank. |
| `MessageTooLongException` | Custom exception | Thrown when the message exceeds 5000 characters. |
| `RuleFileException` | Custom exception | Thrown when `rules.txt` cannot be read or contains a malformed line; caught at startup, which triggers the built-in default rules fallback. |

### 2.3 Inheritance and Polymorphism

The hierarchy is `DetectionRule` (abstract) → `KeywordRule`, `LinkRule`,
`LengthRule`. The abstract method `analyze(String message)` is **overridden by
every subclass, each with different behaviour**:

- `KeywordRule.analyze()` returns the full weight when the regex matches once.
- `LinkRule.analyze()` counts *how many* matching links appear and returns the
  weight plus 5 points per extra link — the same method signature, heavier logic.
- `LengthRule.analyze()` returns 0 always; its real work happens in its own
  `isEligible()` method, showing that a subclass may replace inherited behaviour
  completely.

Polymorphism in action: the scoring loop in `ScamChecker.analyzeMessage()` holds
a plain `DetectionRule[]` array and calls `rule.analyze(message)` on every
element through the parent reference — one line of code, three different
behaviours chosen at runtime. `RuleLoader.addRule()` is also polymorphic: based
on the TYPE column it instantiates the correct subclass, and the rest of the
program never needs to know which one it is.

### 2.4 Data Files

| File Name | Format | Example Line |
|---|---|---|
| `rules.txt` | `POINTS\|TYPE\|REGEX\|REASON` (TYPE = KEYWORD, LINK or LENGTH; # lines are comments) | `30\|KEYWORD\|(?i)\b(winner\|won\|lottery)\b\|Claims you won a prize — classic lottery scam.` |
| `history.txt` | `SCORE\|VERDICT\|MESSAGE` (one line per check, appended automatically) | `100\|HIGH RISK — almost certainly a scam...\|CONGRATULATIONS! You won...` |

On startup the program loads `rules.txt`; if the file is missing or malformed it
catches `RuleFileException` and falls back to the identical built-in default
rules, so the program always runs. Every analysis is appended to `history.txt`,
which is loaded back into arrays on the next launch — restoring the history of
previous checks after a restart.

---

## 3. Implementation Details

### 3.1 Use of Arrays (No Collections)

All storage uses plain arrays with integer counters — no ArrayList, HashMap or
any Collection class:

```java
// RuleLoader: fixed-capacity array + counter
private final DetectionRule[] rules = new DetectionRule[MAX_RULES]; // MAX_RULES = 100
private int ruleCount = 0;

public void addRule(String type, String regex, int points, String reason) {
    if (ruleCount >= MAX_RULES) {
        return; // guard: array full
    }
    switch (type) {                       // polymorphic factory
        case "KEYWORD" -> rules[ruleCount++] = new KeywordRule(regex, points, reason);
        case "LINK"    -> rules[ruleCount++] = new LinkRule(regex, points, reason);
        case "LENGTH"  -> rules[ruleCount++] = new LengthRule(points, reason);
    }
}
```

The same pattern is used in `HistoryStore` (parallel `int[]` / `String[]` arrays
with `entryCount`) and for the list of triggered reasons in `ScamChecker`.

### 3.2 Key Methods and Business Rules

| Method | Explanation |
|---|---|
| `ScamChecker.main()` | Loads rules (with fallback) and history, then starts the HTTP server with two handlers. |
| `RuleLoader.load()` | Reads `rules.txt` line-by-line, skipping blanks/comments, parsing each into a rule; throws `RuleFileException` when the file is unreadable or empty. |
| `DetectionRule.analyze()` | Abstract scoring method — overridden by each subclass (see 2.3). |
| `ScamChecker.analyzeMessage()` | Core loop: calls every rule's `analyze()` polymorphically, accumulates points and reasons into arrays, applies the +5 short-message bonus (only if another rule triggered) and caps the score at 100. |
| `ScamChecker.verdictFor()` | Maps score to verdict bands: 60+ HIGH RISK, 30–59 SUSPICIOUS, 15–29 CAUTION, below 15 LOW RISK. |
| `ScamChecker.checkAndRecord()` | Validates input (throws `EmptyMessageException` / `MessageTooLongException`), runs the analysis, and appends the result to `history.txt`. |
| `HistoryStore.save()` / `load()` | Append-mode file writing and startup reloading of the history arrays (see 3.4). |
| `ScamChecker.q()` | Escapes strings for safe JSON output. |

### 3.3 Custom Exception Handling

| Exception | When It Is Thrown | Where It Is Caught / Handled |
|---|---|---|
| `EmptyMessageException` | `checkAndRecord()` receives a blank message. | Caught in `handleCheck()` and converted into a JSON error (`score:-1`); the web page displays "Please enter a message to check." in amber. |
| `MessageTooLongException` | `checkAndRecord()` receives a message over 5000 characters. | Caught in `handleCheck()` the same way; the page shows the limit message. |
| `RuleFileException` | `RuleLoader.load()` cannot read `rules.txt`, finds no valid rules, or hits a malformed line. | Caught in `ScamChecker.loadRules()` at startup, which prints a warning and loads the built-in default rules so the program still runs. |

### 3.4 File Input and Output

**Saving:** after every successful analysis, `HistoryStore.save()` opens
`history.txt` with a `FileWriter` in **append mode** wrapped in a `PrintWriter`
and writes one line `SCORE|VERDICT|MESSAGE` (newlines inside the message are
replaced with spaces). **Loading:** on startup, `HistoryStore.load()` reads the
file line-by-line with a `BufferedReader`, splits each line on the first two
pipes (messages may contain `|`), parses the score, and fills the parallel
arrays until `entryCount` reaches `MAX_ENTRIES` (500). Malformed lines are
skipped; a missing file (first run) is silently treated as an empty history.
This restores the program's state on every restart — verified by running the
server twice: the second run prints "Loaded 15 rules and 2 previous check(s)."

### 3.5 Frontend and Connection to the Backend

The frontend is **HTML, CSS and JavaScript** (single page, dark theme, mobile
responsive). Main screens/flow:
1. **Main screen** — title, short explanation, and a large textarea to paste the
   suspicious message.
2. **Results area** — appears after clicking "Check message": a colour-coded
   progress bar (green → amber → red) showing the 0–100 score, the verdict line,
   and a bulleted list of every detected warning sign. Custom-exception errors
   (empty/too-long input) appear as an amber message in the same area.
3. **Safety tip footer** — reminds users this is a heuristic tool and to verify
   with the official company website.

**Connection to backend:** the page's JavaScript calls
`fetch('/check', { method: 'POST', body: ... })` and receives JSON
(`{score, verdict, reasons[]}`), then updates the bar colour, width, verdict
text and reasons list. A real client–server design: HTML/JS presentation layer,
Java HTTP server (`com.sun.net.httpserver`, no external libraries) as the
analysis layer.

### 3.6 AI Feature

The intelligent component is the **weighted rule engine**: 15 rules with
point weights (5–35) are evaluated against the message, then combined into a
scored verdict with band thresholds — a simple expert-system approach to scam
detection. Example:

- **Input:** `CONGRATULATIONS! You won a $5000 lottery prize. Click this link within 24 hours: http://bit.ly/claim-now. Send the code to verify your account!!!`
- **Output:** score **100/100**, verdict **HIGH RISK**, with 6 detected reasons (prize claim, urgency, account verification phishing, shortened link, OTP request, click-the-link pressure).
- A normal message ("Hey, lunch tomorrow?") scores **0/100 LOW RISK**.

---

## 4. Screenshots of Output

✏️ Take these yourself and insert them (run the site at http://localhost:8080):
- Figure 1: Main screen with empty textarea.
- Figure 2: A scam message scored 100/100 HIGH RISK with reasons listed.
- Figure 3: A harmless message ("lunch tomorrow?") scored LOW RISK.
- Figure 4: The empty-input prompt (EmptyMessageException shown in amber).
- Figure 5: `history.txt` contents after several checks.
- Figure 6: Console on restart showing "Loaded ... previous check(s)" — data reloading after restart.

---

## 5. Requirements Checklist

| # | Requirement | Done? | Evidence |
|---|---|---|---|
| 1 | Backend written in Java | **Yes** | `ScamChecker.java` + 9 other classes, section 3.2 |
| 2 | GUI frontend connected to the backend | **Yes** | HTML/CSS/JS page + `/check` JSON API, section 3.5, Figure 2 |
| 3 | Plain arrays with counters (no Collections) | **Yes** | `RuleLoader`, `HistoryStore`, `analyzeMessage()`, section 3.1 |
| 4 | Inheritance and polymorphism | **Yes** | `DetectionRule` → `KeywordRule`/`LinkRule`/`LengthRule`, sections 2.1/2.3 |
| 5 | Custom exceptions thrown and caught | **Yes** | 3 exceptions, section 3.3, Figure 4 |
| 6 | Data saved to and reloaded from files | **Yes** | `rules.txt` + `history.txt`, section 3.4, Figures 5–6 |
| 7 | AI feature | **Yes** | Weighted rule-engine expert system, section 3.6 |
| 8 | All planned features working | **Yes** | Verified: scam=100/100, normal=0/100, empty=friendly error, history persists across restart |

---

## 6. Challenges Faced

| Challenge | How It Was Solved |
|---|---|
| Designing regex rules that catch scams without flagging normal messages (e.g. "I won the game" vs. a lottery scam). | Tuned patterns to require scam-context word pairs (e.g. "verify" near "account"), then tested against both scam texts and ordinary conversation; ordinary messages score 0 while known scam templates score 60–100. |
| Loading rules from `rules.txt` when the regexes themselves contain the `\|` separator character. | Split each line manually: the first two pipes separate points and type, the **last** pipe separates the reason, leaving everything between as the intact regex. |
| Connecting a web frontend to a Java program with no framework. | Used the JDK's built-in `com.sun.net.httpserver.HttpServer` — no external libraries — with one handler for the page and one JSON API endpoint; `fetch()` on the frontend consumes the JSON. |
| Translating a numeric score into something non-technical users understand. | Score bands with colour coding (green/amber/red) and plain-language reasons so users learn the *tactic*, not just the score. |
| (Teamwork) Keeping all four members' code consistent. | Shared the project through Git with a single main branch; one member reviews and merges changes. |

## 7. Conclusion

The Scam Messenger Checker demonstrates a complete client–server system: an
HTML/CSS/JS frontend connected over HTTP to a pure-Java backend organised into
an inheritance hierarchy of detection rules, storing data in plain arrays,
validating input with custom exceptions, and persisting both its configuration
(rules.txt) and its results (history.txt) across restarts. It shows that
meaningful scam detection does not require heavy infrastructure — a well-designed
rule engine already catches the most common scam templates. What we learned:
regex-based text analysis, JSON APIs, the JDK's built-in HTTP server, file I/O
design that survives malformed data, and designing explanations for
non-technical users. Future improvements: a machine-learning classifier trained
on labelled scam corpora, multi-language support (BM/Chinese/Tamil scam
patterns), image/screenshot checking, and a community database of reported scam
messages.

## 8. Individual Contribution

✏️ Ask each member to confirm their actual tasks before submitting.

| Member Name | Matric No. | Tasks / Classes Completed |
|---|---|---|
| NURULHUDA BINTI HISHAM | 26006173 | Leader; backend rule engine and scoring (`ScamChecker.java`, `DetectionRule` hierarchy), project report |
| PUTERI IYLIA QISTIENA BINTI MOHAMAD HELMI | 26006872 | [frontend page design and testing — confirm] |
| YAP JIE SEE | 26076513 | [rule research and testing — confirm] |
| SELINA TAI XING LIN | 26006094 | [documentation and screenshots — confirm] |

## 9. References

[1] Oracle Corp. (2024). *Class HttpServer (Java SE API documentation)*. https://docs.oracle.com/en/java/javase/21/docs/api/jdk.httpserver/com/sun/net/httpserver/HttpServer.html
[2] Oracle Corp. (2024). *Class Pattern (Java Regular Expressions)*. https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/util/regex/Pattern.html
[3] MDN Web Docs. (2025). *Using the Fetch API*. https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API/Using_Fetch
[4] ScamWatch Malaysia. (2025). *Common scam types*. https://www.scamwatch.gov.my
[5] Apache Software Foundation. (2024). *Maven — Project Object Model (pom.xml) reference*. https://maven.apache.org/pom.html
