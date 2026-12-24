package demo;

import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

public class SeguridadCerrada {

    @Bean
    SecurityFilterChain cadena(HttpSecurity http) throws Exception {
        // ok: omega-auth-java-permitall-amplio
        http.authorizeHttpRequests(a -> a
            .requestMatchers("/publico/**", "/login").permitAll()
            .anyRequest().authenticated());
        return http.build();
    }

    @Bean
    SecurityFilterChain estaticos(HttpSecurity http) throws Exception {
        // ok: omega-auth-java-permitall-amplio
        http.authorizeHttpRequests(a -> a.requestMatchers("/health").permitAll().anyRequest().authenticated());
        return http.build();
    }
}
