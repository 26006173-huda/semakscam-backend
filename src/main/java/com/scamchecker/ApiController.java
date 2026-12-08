package com.scamchecker;

import jakarta.annotation.PostConstruct;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
@CrossOrigin(
    origins = "*",
    allowedHeaders = "*",
    methods = {RequestMethod.GET, RequestMethod.POST, RequestMethod.OPTIONS}
)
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

    @PostMapping(value = "/check", consumes = MediaType.ALL_VALUE)
    public Map<String, Object> checkMessage(@RequestParam Map<String, String> params) {
        String message = params.getOrDefault("message", "");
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