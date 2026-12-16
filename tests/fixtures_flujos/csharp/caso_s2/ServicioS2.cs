using System.Data.Common;

namespace Demo.CasoS2;

public class ServicioS2
{
    private readonly RepositorioS2 _repo = new();

    public DbDataReader Buscar(string id)
    {
        var numero = long.Parse(id);
        return _repo.PorId(numero);
    }
}
