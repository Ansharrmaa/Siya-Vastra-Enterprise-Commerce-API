package com.auth.reglog.security;

import com.auth.reglog.repository.ProductRepository;
import com.auth.reglog.repository.UserRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Verifies that SQL injection payloads across auth, catalog search, and recovery endpoints
 * are neutralized by parameterized JPA queries and input validation without data loss or 500 errors.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class SqlInjectionProtectionTest {

    private static final List<String> SQLI_PAYLOADS = List.of(
        "' OR '1'='1",
        "admin' --",
        "' OR 1=1 --",
        "'; DROP TABLE users; --",
        "' UNION SELECT 1, 'admin', 'hash' --",
        "\" OR \"1\"=\"1\" /*"
    );

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private ProductRepository productRepository;

    @MockitoBean
    private JavaMailSender javaMailSender;

    @Test
    @DisplayName("V1 login endpoint rejects SQL injection payloads without auth bypass or DB damage")
    void v1LoginRejectsSqlInjectionPayloads() throws Exception {
        long initialUsers = userRepository.count();

        for (String payload : SQLI_PAYLOADS) {
            String body = objectMapper.writeValueAsString(Map.of(
                "identifier", payload,
                "password", payload
            ));

            mockMvc.perform(post("/api/v1/auth/login")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(body))
                .andExpect(status().is4xxClientError())
                .andExpect(jsonPath("$.token").doesNotExist());
        }

        assertThat(userRepository.count()).isEqualTo(initialUsers);
    }

    @Test
    @DisplayName("Storefront /api/auth/login endpoint rejects SQL injection payloads")
    void apiAuthLoginRejectsSqlInjectionPayloads() throws Exception {
        long initialUsers = userRepository.count();

        for (String payload : SQLI_PAYLOADS) {
            String body = objectMapper.writeValueAsString(Map.of(
                "username", payload,
                "password", payload
            ));

            mockMvc.perform(post("/api/auth/login")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(body))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.token").doesNotExist());
        }

        assertThat(userRepository.count()).isEqualTo(initialUsers);
    }

    @Test
    @DisplayName("Product search and category filters neutralize SQL injection payloads and enforce length bounds")
    void productCatalogNeutralizesSqlInjectionAndOversizedQueries() throws Exception {
        long initialProducts = productRepository.count();

        for (String payload : SQLI_PAYLOADS) {
            mockMvc.perform(get("/api/products")
                    .param("q", payload)
                    .param("category", payload)
                    .param("state", payload)
                    .param("sort", payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.products").isArray())
                .andExpect(jsonPath("$.products").isEmpty());
        }

        String oversized = "a".repeat(121);
        mockMvc.perform(get("/api/products").param("q", oversized))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.message").value("Validation failed"));

        assertThat(productRepository.count()).isEqualTo(initialProducts);
    }

    @Test
    @DisplayName("Forgot-password endpoint safely handles SQL injection payloads without 500 or table loss")
    void forgotPasswordNeutralizesSqlInjectionPayloads() throws Exception {
        long initialUsers = userRepository.count();

        for (String payload : SQLI_PAYLOADS) {
            String body = objectMapper.writeValueAsString(Map.of("email", payload));

            mockMvc.perform(post("/api/v1/auth/forgot-password")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(body))
                .andExpect(result ->
                    assertThat(result.getResponse().getStatus()).isLessThan(500)
                );
        }

        assertThat(userRepository.count()).isEqualTo(initialUsers);
    }
}
