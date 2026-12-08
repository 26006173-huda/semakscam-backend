package com.scamchecker;


import com.scamchecker.DetectionRule;

/**
 * Keyword rule: triggers when its regex matches anywhere in the message.
 * Used for prize claims, urgency, gift cards, OTP requests, etc.
 */
public class KeywordRule extends DetectionRule {

    public KeywordRule(String regex, int points, String reason) {
        super(regex, points, reason);
    }

    @Override
    public int analyze(String message) {
        return matches(message) ? points : 0;
    }
}
