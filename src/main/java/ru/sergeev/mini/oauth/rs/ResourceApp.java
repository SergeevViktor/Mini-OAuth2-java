package ru.sergeev.mini.oauth.rs;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Import;
import ru.sergeev.mini.oauth.common.JpaConfig;

@SpringBootApplication(scanBasePackages = {"ru.sergeev.mini.oauth.common", "ru.sergeev.mini.oauth.rs"})
@Import(JpaConfig.class)
public class ResourceApp {

    public static void main(String[] args) {
        SpringApplication.run(ResourceApp.class, args);
    }
}
