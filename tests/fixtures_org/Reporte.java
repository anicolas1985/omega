class Reporte {
    void inseguro() {
        String filtro = Entrada.leer("filtro");
        Db.ejecutar("SELECT * FROM r WHERE x = '" + filtro + "'"); // ESPERA org.sql-envoltorio-propio
    }

    void seguro() {
        String filtro = Limpiar.sql(Entrada.leer("filtro"));
        Db.ejecutar("SELECT * FROM r WHERE x = '" + filtro + "'");
    }
}
