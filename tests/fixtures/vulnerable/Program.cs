using System;
using System.Data.SqlClient;
using System.Security.Cryptography;

public class Lookup
{
    public void Find(string name, SqlConnection conn)
    {
        var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + name + "'", conn);
        var hash = MD5.Create().ComputeHash(new byte[] { 1, 2, 3 });
    }
}
