package com.scamchecker;

import jakarta.annotation.PostConstruct;
import org.springframework.web.bind.annotation.*;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class ApiController {

    @PostConstruct
    public void init() {
        try {
            Method loadRules = ScamChecker.class.getDeclaredMethod("loadRules");
            loadRules.setAccessible(true);
            loadRules.invoke(null);
        } catch (Exception e) {
            System.err.println("Could not initialize rules: " + e.getMessage());
        }
    }

    @GetMapping("/hello")
    public Map<String, String> sayHello() {
        return Map.of("message", "Connected to Java scam-checker!");
    }

    @PostMapping("/check")
    public Map<String, Object> checkMessage(@RequestParam(value = "message", defaultValue = "") String message) {
        try {
            ScamChecker.AnalysisResult r = ScamChecker.checkAndRecord(message);
            List<String> reasons = Arrays.asList(Arrays.copyOf(r.reasons, r.reasonCount));
            return Map.of(
                "score", r.score,
                "verdict", r.verdict,
                "reasons", reasons
            );
        } catch (EmptyMessageException | MessageTooLongException e) {
            return Map.of(
                "score", -1,
                "verdict", e.getMessage(),
                "reasons", List.of()
            );
        }
    }
}