using System.Data.Common;

namespace Demo.CasoV2;

public class ServicioV2
{
    private readonly RepositorioV2 _repo = new();

    public DbDataReader Buscar(string nombre)
    {
        var filtro = nombre.Trim() + "%";
        return _repo.PorPrefijo(filtro);
    }
}
