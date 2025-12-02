package com.example.lab.controller;

import com.example.lab.annotation.RequiresToken;
import com.example.lab.service.TokenService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api")
public class AuthController {

    private final TokenService tokenService;

    public AuthController(TokenService tokenService) {
        this.tokenService = tokenService;
    }

    @PostMapping("/login")
    public Map<String, String> login(@RequestParam String username) {
        String token = tokenService.generateToken(username, "student");
        return Map.of("token", token);
    }

    @RequiresToken
    @GetMapping("/data")
    public String getData(HttpServletRequest request) {
        return "Привіт, " + request.getAttribute("username") + "! Це захищені дані.";
    }

    @RequiresToken
    @PostMapping("/logout")
    public String logout(HttpServletRequest request) {
        String token = request.getHeader("Authorization").substring(7);
        tokenService.invalidateToken(token);
        return "Ви вийшли з системи.";
    }
}