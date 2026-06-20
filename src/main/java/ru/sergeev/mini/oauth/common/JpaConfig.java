package ru.sergeev.mini.oauth.common;

import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

@Configuration
@EntityScan(basePackages = "ru.sergeev.mini.oauth.common.entity")
@EnableJpaRepositories(basePackages = "ru.sergeev.mini.oauth.common.repository")
public class JpaConfig {
}
