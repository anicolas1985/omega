class SpringCfg {
  void abrirTodo(HttpSecurity http) throws Exception {
    http.authorizeRequests().anyRequest().permitAll(); // ESPERA omega-spring-endpoints-sin-autenticacion
    http.authorizeHttpRequests(a -> a.requestMatchers("/**").permitAll()); // ESPERA omega-spring-endpoints-sin-autenticacion
  }

  void rutasPuntuales(HttpSecurity http) throws Exception {
    http.authorizeRequests().antMatchers("/login", "/health").permitAll().anyRequest().authenticated();
    http.authorizeHttpRequests(a -> a.requestMatchers("/publico/**").permitAll());
  }

  void apiSinEstado(HttpSecurity http) throws Exception {
    http.csrf().disable(); // ESPERA omega-spring-csrf-deshabilitado
  }
}
