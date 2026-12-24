package demo;

import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

public class SeguridadAbierta {

    @Bean
    SecurityFilterChain todo(HttpSecurity http) throws Exception {
        // ruleid: omega-auth-java-permitall-amplio
        http.authorizeHttpRequests(a -> a.anyRequest().permitAll());
        return http.build();
    }

    @Bean
    SecurityFilterChain patron(HttpSecurity http) throws Exception {
        // ruleid: omega-auth-java-permitall-amplio
        http.authorizeHttpRequests(a -> a
            .requestMatchers("/**").permitAll());
        return http.build();
    }

    @Bean
    SecurityFilterChain antiguo(HttpSecurity http) throws Exception {
        // ruleid: omega-auth-java-permitall-amplio
        http.authorizeRequests().antMatchers("/**").permitAll();
        return http.build();
    }
}
