package com.platform.gateway;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan(basePackages = "com.platform.gateway")
public class BastionGatewayApplication {

    public static void main(String[] args) {
        SpringApplication.run(BastionGatewayApplication.class, args);
    }
}