using System.ComponentModel;

namespace Eclusa.Installer
{
    [RunInstaller(true)]
    public class EclusaInstaller : System.Configuration.Install.Installer
    {
        public EclusaInstaller()
        {
            this.Installers.Add(new EclusaServiceInstaller());
        }
    }
}