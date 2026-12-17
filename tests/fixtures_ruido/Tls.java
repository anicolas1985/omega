import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509TrustManager;

class Tls {
  void inseguro(HttpsURLConnection c) {
    c.setHostnameVerifier((h, s) -> true); // ESPERA omega-java-tls-sin-validar
    HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true); // ESPERA omega-java-tls-sin-validar
    HostnameVerifier v = new HostnameVerifier() { // ESPERA omega-java-tls-sin-validar
      public boolean verify(String host, SSLSession session) { return true; }
    };
    X509TrustManager t = new X509TrustManager() { // ESPERA omega-java-tls-sin-validar
      public void checkClientTrusted(X509Certificate[] c, String a) { }
      public void checkServerTrusted(X509Certificate[] c, String a) { }
      public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    };
  }

  void seguro(HttpsURLConnection c, String esperado) {
    c.setHostnameVerifier((h, s) -> h.equals(esperado));
    HostnameVerifier v = new HostnameVerifier() {
      public boolean verify(String host, SSLSession session) { return host.endsWith(".banco.local"); }
    };
    X509TrustManager t = new X509TrustManager() {
      public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException { }
      public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { validar(c); }
      public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
      private void validar(X509Certificate[] c) { }
    };
  }
}
