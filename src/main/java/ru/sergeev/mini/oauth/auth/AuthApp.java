package ru.sergeev.mini.oauth.auth;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Import;
import ru.sergeev.mini.oauth.common.JpaConfig;

@SpringBootApplication(scanBasePackages = {"ru.sergeev.mini.oauth.common", "ru.sergeev.mini.oauth.auth"})
@Import(JpaConfig.class)
public class AuthApp {

    public static void main(String[] args) {
        SpringApplication.run(AuthApp.class, args);
    }
}
