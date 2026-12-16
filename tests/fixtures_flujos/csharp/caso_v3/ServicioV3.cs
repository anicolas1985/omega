using System.Data.Common;

namespace Demo.CasoV3;

public class ServicioV3
{
    private readonly RepositorioV3 _repo = new();

    public DbDataReader Buscar(string nombre)
    {
        return Interno(nombre);
    }

    private DbDataReader Interno(string valor)
    {
        return _repo.PorNombre(valor);
    }
}
