package com.scamchecker;


import com.scamchecker.DetectionRule;

/**
 * Link rule: inspects URLs. Overrides analyze() with stricter behaviour than a
 * plain keyword match — it counts how many distinct suspicious links appear and
 * awards the weight once, plus a smaller extra hit for every additional one.
 */
public class LinkRule extends DetectionRule {

    private static final int EXTRA_PER_LINK = 5;
    private static final int MAX_LINKS_COUNTED = 5;

    public LinkRule(String regex, int points, String reason) {
        super(regex, points, reason);
    }

    @Override
    public int analyze(String message) {
        java.util.regex.Matcher m = pattern.matcher(message);
        int links = 0;
        while (m.find() && links < MAX_LINKS_COUNTED) {
            links++;
        }
        if (links == 0) {
            return 0;
        }
        return points + (links - 1) * EXTRA_PER_LINK;
    }
}
