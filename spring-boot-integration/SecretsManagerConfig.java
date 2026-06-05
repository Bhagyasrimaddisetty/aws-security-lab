// spring-boot-integration/SecretsManagerConfig.java
// Replaces hardcoded application.properties DB credentials
// with live retrieval from AWS Secrets Manager.
//
// Dependencies (pom.xml):
//   software.amazon.awssdk:secretsmanager
//   com.fasterxml.jackson.core:jackson-databind

package com.example.security.config;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.boot.jdbc.DataSourceBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.secretsmanager.SecretsManagerClient;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueRequest;
import software.amazon.awssdk.services.secretsmanager.model.GetSecretValueResponse;

import javax.sql.DataSource;

/**
 * Configures the DataSource using credentials from AWS Secrets Manager.
 *
 * Before (insecure — hardcoded):
 *   spring.datasource.url=jdbc:postgresql://mydb.host:5432/appdb
 *   spring.datasource.username=app_user
 *   spring.datasource.password=SuperSecret123
 *
 * After (this class): credentials are fetched at runtime via the SDK.
 * No credentials in application.properties, env vars, or source control.
 */
@Configuration
public class SecretsManagerConfig {

    private static final String SECRET_NAME = "prod/myapp/db-credentials";
    private static final Region AWS_REGION   = Region.US_EAST_1;

    @Bean
    public DataSource dataSource() {
        DbCredentials creds = fetchDbCredentials();

        String jdbcUrl = String.format(
            "jdbc:postgresql://%s:%d/%s",
            creds.host, creds.port, creds.dbname
        );

        return DataSourceBuilder.create()
            .url(jdbcUrl)
            .username(creds.username)
            .password(creds.password)
            .driverClassName("org.postgresql.Driver")
            .build();
    }

    private DbCredentials fetchDbCredentials() {
        SecretsManagerClient client = SecretsManagerClient.builder()
            .region(AWS_REGION)
            .build();

        GetSecretValueRequest request = GetSecretValueRequest.builder()
            .secretId(SECRET_NAME)
            .build();

        GetSecretValueResponse response = client.getSecretValue(request);
        String secretJson = response.secretString();

        try {
            ObjectMapper mapper = new ObjectMapper();
            JsonNode node = mapper.readTree(secretJson);

            DbCredentials creds = new DbCredentials();
            creds.host     = node.get("host").asText();
            creds.port     = node.get("port").asInt(5432);
            creds.dbname   = node.get("dbname").asText();
            creds.username = node.get("username").asText();
            creds.password = node.get("password").asText();
            return creds;
        } catch (Exception e) {
            throw new RuntimeException("Failed to parse DB credentials from Secrets Manager", e);
        }
    }

    private static class DbCredentials {
        String host;
        int    port;
        String dbname;
        String username;
        String password;
    }
}
