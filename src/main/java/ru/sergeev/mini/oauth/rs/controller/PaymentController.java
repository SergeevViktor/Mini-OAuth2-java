package ru.sergeev.mini.oauth.rs.controller;

import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import ru.sergeev.mini.oauth.common.model.AccessTokenPayload;
import ru.sergeev.mini.oauth.rs.dto.PaymentDto;
import ru.sergeev.mini.oauth.rs.service.PaymentService;

import java.util.List;

@RestController
@RequestMapping("/api/payments")
@RequiredArgsConstructor
public class PaymentController {

    private final PaymentService paymentService;

    @GetMapping
    public ResponseEntity<?> getPayments(HttpServletRequest request) {
        AccessTokenPayload payload = (AccessTokenPayload) request.getAttribute("tokenPayload");
        if (payload == null || !payload.getScopes().contains("payments:read")) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body("Missing required scope: payments:read");
        }

        List<PaymentDto> payments = paymentService.getAll();
        return ResponseEntity.ok(payments);
    }

    @PostMapping
    public ResponseEntity<?> createPayment(HttpServletRequest request,
                                           @RequestBody PaymentDto paymentDto) {
        AccessTokenPayload payload = (AccessTokenPayload) request.getAttribute("tokenPayload");
        if (payload == null || !payload.getScopes().contains("payments:write")) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body("Missing required scope: payments:write");
        }

        if (paymentDto.getAmount() == null || paymentDto.getAmount() <= 0) {
            return ResponseEntity.badRequest().body("Amount must be positive");
        }

        PaymentDto created = paymentService.create(paymentDto);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }
}