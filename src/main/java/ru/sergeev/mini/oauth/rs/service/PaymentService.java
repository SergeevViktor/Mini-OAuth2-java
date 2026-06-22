package ru.sergeev.mini.oauth.rs.service;

import org.springframework.stereotype.Service;
import ru.sergeev.mini.oauth.rs.dto.PaymentDto;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

@Service
public class PaymentService {
    private final List<PaymentDto> payments = new ArrayList<>();
    private final AtomicLong idGenerator = new AtomicLong(1);

    public List<PaymentDto> getAll() {
        return new ArrayList<>(payments);
    }

    public PaymentDto create(PaymentDto payment) {
        payment.setId(idGenerator.getAndIncrement());
        payment.setStatus("created");
        payments.add(payment);
        return payment;
    }
}
