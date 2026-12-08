package com.scamchecker;


import com.scamchecker.DetectionRule;

/**
 * Length rule: does NOT use its regex on the text at all — it demonstrates that
 * a subclass can override analyze() with completely different behaviour.
 * Awards a bonus when a message that already triggered scam signals is very
 * short, because short scam texts leave few other clues.
 */
public class LengthRule extends DetectionRule {

    public static final int SHORT_LIMIT = 60;

    public LengthRule(int points, String reason) {
        super("(never matches)", points, reason);
    }

    @Override
    public int analyze(String message) {
        // points only apply when the caller passes the "already suspicious" flag
        return 0;
    }

    /** Two-step check used by the engine: eligibility, then the actual points. */
    public boolean isEligible(String message, boolean alreadySuspicious) {
        return alreadySuspicious && message.length() < SHORT_LIMIT && !message.isBlank();
    }

    @Override
    public String getReason() {
        return reason; // only listed when the bonus is applied
    }
}
