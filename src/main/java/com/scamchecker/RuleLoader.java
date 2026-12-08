package com.scamchecker;

import com.scamchecker.LengthRule;
import com.scamchecker.LinkRule;
import com.scamchecker.KeywordRule;
import com.scamchecker.DetectionRule;
import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;

/**
 * Loads detection rules from rules.txt.
 * Line format: POINTS|TYPE|REGEX|REASON   where TYPE is KEYWORD, LINK or LENGTH.
 * All rules are stored in a PLAIN ARRAY with a counter (no Collections).
 */
public class RuleLoader {

    public static final int MAX_RULES = 100;

    private final DetectionRule[] rules = new DetectionRule[MAX_RULES];
    private int ruleCount = 0;

    public DetectionRule[] getRules() { return rules; }
    public int getRuleCount() { return ruleCount; }

    /**
     * Reads rules.txt; throws RuleFileException if the file is missing or a
     * line is malformed. The caller catches it and falls back to defaults.
     */
    public void load(String filename) throws RuleFileException {
        try (BufferedReader br = new BufferedReader(new FileReader(filename))) {
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue; // blank lines and comments are allowed
                }
                addParsed(line);
            }
        } catch (IOException e) {
            throw new RuleFileException("Cannot read " + filename + ": " + e.getMessage());
        }
        if (ruleCount == 0) {
            throw new RuleFileException("No valid rules found in " + filename);
        }
    }

    /** Parses one rules.txt line and appends it to the array. */
    private void addParsed(String line) throws RuleFileException {
        // points and type are the first two fields; the regex itself contains
        // '|' characters, so the reason is separated from it at the LAST pipe
        int p1 = line.indexOf('|');
        int p2 = line.indexOf('|', p1 + 1);
        if (p1 < 0 || p2 < 0) {
            throw new RuleFileException("Malformed rule line: " + line);
        }
        int p3 = line.lastIndexOf('|');
        if (p3 <= p2) {
            throw new RuleFileException("Malformed rule line: " + line);
        }
        try {
            int points = Integer.parseInt(line.substring(0, p1).trim());
            String type = line.substring(p1 + 1, p2).trim();
            String regex = line.substring(p2 + 1, p3);
            String reason = line.substring(p3 + 1);
            addRule(type, regex, points, reason);
        } catch (NumberFormatException e) {
            throw new RuleFileException("Points must be a number in line: " + line);
        }
    }

    /**
     * Polymorphic factory: creates the matching DetectionRule subclass based on
     * the TYPE column, and stores it in the plain array using a counter.
     */
    public void addRule(String type, String regex, int points, String reason) {
        if (ruleCount >= MAX_RULES) {
            return; // array full — ignore further rules
        }
        switch (type) {
            case "KEYWORD" -> rules[ruleCount++] = new KeywordRule(regex, points, reason);
            case "LINK"    -> rules[ruleCount++] = new LinkRule(regex, points, reason);
            case "LENGTH"  -> rules[ruleCount++] = new LengthRule(points, reason);
            default -> { /* unknown type: skip */ }
        }
    }
}
