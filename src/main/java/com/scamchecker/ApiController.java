package com.scamchecker;

import org.springframework.web.bind.annotation.*;
import java.util.Map;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*")
public class ApiController {

    @GetMapping("/hello")
    public Map<String, String> sayHello() {
        return Map.of("message", "Connected to Java scam-checker!");
    }
}