package com.example.lab;

import com.example.lab.service.TokenService;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

class TokenLogicTest {

    private final TokenService service = new TokenService();

    @Test
    void testGenerateAndValidate() {
        String token = service.generateToken("Ivan", "admin");
        Assertions.assertNotNull(token);
        Assertions.assertTrue(service.validateToken(token));
    }

    @Test
    void testInvalidation() {
        String token = service.generateToken("Petro", "user");
        service.invalidateToken(token);
        Assertions.assertFalse(service.validateToken(token));
    }
}