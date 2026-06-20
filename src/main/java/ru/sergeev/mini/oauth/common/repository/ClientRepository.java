package ru.sergeev.mini.oauth.common.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import ru.sergeev.mini.oauth.common.entity.Client;

import java.util.Optional;

public interface ClientRepository extends JpaRepository<Client, String> {
    Optional<Client> findByClientId(String clientId);
}