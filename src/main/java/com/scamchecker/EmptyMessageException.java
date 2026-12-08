package com.scamchecker;

// Custom exception: thrown when the submitted message is blank
public class EmptyMessageException extends Exception {
    public EmptyMessageException() {
        super("Please enter a message to check.");
    }
}
