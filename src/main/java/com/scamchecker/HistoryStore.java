package com.scamchecker;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;

/**
 * Persists every analysis to history.txt, one line per check:
 *     SCORE|VERDICT|MESSAGE
 * Messages can contain '|', so when loading we split only the first 2 pipes.
 * Plain arrays with counters are used to hold the loaded history.
 */
public class HistoryStore {

    public static final int MAX_ENTRIES = 500;

    private final int[] scores = new int[MAX_ENTRIES];
    private final String[] verdicts = new String[MAX_ENTRIES];
    private final String[] messages = new String[MAX_ENTRIES];
    private int entryCount = 0;

    public int getEntryCount() { return entryCount; }
    public int getScoreAt(int i) { return scores[i]; }
    public String getVerdictAt(int i) { return verdicts[i]; }
    public String getMessageAt(int i) { return messages[i]; }

    /** Appends one check to history.txt (created if missing). */
    public void save(int score, String verdict, String message, String filename) {
        try (PrintWriter out = new PrintWriter(new FileWriter(filename, true))) {
            out.println(score + "|" + verdict + "|" + message.replace('\n', ' '));
        } catch (IOException e) {
            System.out.println("Warning: could not save history: " + e.getMessage());
        }
    }

    /** Loads history.txt back into the arrays on startup. Missing file = fresh start. */
    public void load(String filename) {
        entryCount = 0;
        try (BufferedReader br = new BufferedReader(new FileReader(filename))) {
            String line;
            while ((line = br.readLine()) != null && entryCount < MAX_ENTRIES) {
                int p1 = line.indexOf('|');
                int p2 = line.indexOf('|', p1 + 1);
                if (p1 < 0 || p2 < 0) {
                    continue; // skip malformed lines
                }
                try {
                    scores[entryCount] = Integer.parseInt(line.substring(0, p1).trim());
                    verdicts[entryCount] = line.substring(p1 + 1, p2);
                    messages[entryCount] = line.substring(p2 + 1);
                    entryCount++;
                } catch (NumberFormatException e) {
                    // skip lines with a bad score
                }
            }
        } catch (IOException e) {
            // first run: no history file yet — that is fine
        }
    }
}
