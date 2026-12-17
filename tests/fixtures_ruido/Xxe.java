import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;

class Xxe {
  void inseguro() throws Exception {
    DocumentBuilderFactory f = DocumentBuilderFactory.newInstance(); // ESPERA omega-java-xxe-sin-deshabilitar
    f.newDocumentBuilder();
  }

  void inseguroSinVariable() throws Exception {
    SAXParserFactory.newInstance().newSAXParser(); // ESPERA omega-java-xxe-sin-deshabilitar
  }

  void staxInseguro() throws Exception {
    XMLInputFactory x = XMLInputFactory.newInstance(); // ESPERA omega-java-xxe-sin-deshabilitar
    x.createXMLStreamReader(new java.io.StringReader("<a/>"));
  }

  void endurecido() throws Exception {
    DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
    f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    f.newDocumentBuilder();
  }

  void endurecidoConAsignacionPosterior() throws Exception {
    SAXParserFactory s;
    s = SAXParserFactory.newInstance();
    s.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    s.newSAXParser();
  }

  void staxEndurecido() throws Exception {
    XMLInputFactory x = XMLInputFactory.newInstance();
    x.setProperty(XMLInputFactory.SUPPORT_DTD, false);
    x.createXMLStreamReader(new java.io.StringReader("<a/>"));
  }
}
