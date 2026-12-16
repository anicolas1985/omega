using System.Data.Common;

namespace Demo.CasoV1;

public class ServicioV1
{
    private readonly RepositorioV1 _repo = new();

    public DbDataReader Buscar(string nombre)
    {
        return _repo.PorNombre(nombre);
    }
}
