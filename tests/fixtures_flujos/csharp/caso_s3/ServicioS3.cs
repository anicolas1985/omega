using System.Data.Common;

namespace Demo.CasoS3;

public class ServicioS3
{
    private readonly RepositorioS3 _repo = new();

    public DbDataReader Buscar(string nombre)
    {
        return _repo.PorNombre("admin");
    }
}
