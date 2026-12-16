using System.Data.Common;

namespace Demo.CasoS1;

public class ServicioS1
{
    private readonly RepositorioS1 _repo = new();

    public DbDataReader Buscar(string nombre)
    {
        return _repo.PorNombre(nombre);
    }
}
