package com.scamchecker;

// Custom exception: thrown when the message exceeds the size limit
public class MessageTooLongException extends Exception {
    public MessageTooLongException(int length, int max) {
        super("Message is " + length + " characters; the limit is " + max + ".");
    }
}
