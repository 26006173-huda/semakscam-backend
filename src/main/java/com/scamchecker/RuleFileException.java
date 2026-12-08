package com.scamchecker;

// Custom exception: thrown when rules.txt is missing or contains a malformed line
public class RuleFileException extends Exception {
    public RuleFileException(String message) {
        super(message);
    }
}
