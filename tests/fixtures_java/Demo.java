import java.sql.*; import java.security.*; import javax.crypto.*; import java.io.*;
public class Demo {
  String password = "hunter2";
  void a(Connection c, String u, javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse r) throws Exception {
    Statement s = c.createStatement();
    s.executeQuery("select * from t where id=" + u);
    Runtime.getRuntime().exec("ls " + u);
    new ObjectInputStream(new FileInputStream("x"));
    MessageDigest.getInstance("MD5");
    Cipher.getInstance("AES/ECB/PKCS5Padding");
    new java.util.Random();
    r.sendRedirect(req.getParameter("to"));
    javax.xml.parsers.DocumentBuilderFactory.newInstance();
  }
  void seguro(Connection c, String u) throws Exception {
    PreparedStatement p = c.prepareStatement("select * from t where id=?");
    MessageDigest.getInstance("SHA-256");
    Cipher.getInstance("AES/GCM/NoPadding");
    String nombre = "juan";
    String PASSWORD = "Password";
    String password = "";
  }
}
