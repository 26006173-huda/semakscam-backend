package com.scamchecker;

import java.util.regex.Pattern;

/**
 * Abstract parent of all detection rules.
 * Each rule owns a regex pattern, a point weight and a plain-language reason.
 * Subclasses override analyze() to decide HOW the pattern is applied.
 */
public abstract class DetectionRule {

    protected final Pattern pattern;
    protected final int points;
    protected final String reason;

    protected DetectionRule(String regex, int points, String reason) {
        this.pattern = Pattern.compile(regex);
        this.points = points;
        this.reason = reason;
    }

    public int getPoints() { return points; }
    public String getReason() { return reason; }

    /**
     * How many points this rule awards for the given message.
     * Returns 0 when the rule does not trigger.
     * Overridden by every subclass — this is where polymorphism happens.
     */
    public abstract int analyze(String message);

    /** Common helper: does the pattern appear anywhere in the text? */
    protected boolean matches(String message) {
        return pattern.matcher(message).find();
    }
}
