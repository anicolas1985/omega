@CrossOrigin(origins = "*")
class Sec { void cfg(HttpSecurity http) throws Exception { http.csrf().disable(); http.authorizeRequests().antMatchers("/a").permitAll(); } }
