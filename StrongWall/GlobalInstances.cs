using System;
using System.Drawing;
using System.Diagnostics.CodeAnalysis;
using StrongWall.DatabaseClasses;

namespace StrongWall
{
    internal static class GlobalInstances
    {
        [AllowNull]
        internal static AppDatabase AppDatabase;
        [AllowNull]
        internal static Controller Controller;
        internal static Guid ClientChangeset;
        internal static Guid ServerChangeset;

        public static void InitClient()
        {
            Controller ??= new Controller("StrongWallController");
        }

        [AllowNull]
        private static Bitmap _ApplyBtnIcon = null;
        internal static Bitmap ApplyBtnIcon
        {
            get
            {
                if (null == _ApplyBtnIcon)
                    _ApplyBtnIcon = Utils.FitIcon(Resources.Icons.accept);

                return _ApplyBtnIcon;
            }
        }

        [AllowNull]
        private static Bitmap _CancelBtnIcon = null;
        internal static Bitmap CancelBtnIcon
        {
            get
            {
                if (null == _CancelBtnIcon)
                    _CancelBtnIcon = Utils.FitIcon(Resources.Icons.cancel);

                return _CancelBtnIcon;
            }
        }

        [AllowNull]
        private static Bitmap _UninstallBtnIcon = null;
        internal static Bitmap UninstallBtnIcon
        {
            get
            {
                if (null == _UninstallBtnIcon)
                    _UninstallBtnIcon = Utils.FitIcon(Resources.Icons.uninstall);

                return _UninstallBtnIcon;
            }
        }

        [AllowNull]
        private static Bitmap _AddBtnIcon = null;
        internal static Bitmap AddBtnIcon
        {
            get
            {
                if (null == _AddBtnIcon)
                    _AddBtnIcon = Utils.FitIcon(Resources.Icons.add);

                return _AddBtnIcon;
            }
        }

        [AllowNull]
        private static Bitmap _ModifyBtnIcon = null;
        internal static Bitmap ModifyBtnIcon
        {
            get
            {
                if (null == _ModifyBtnIcon)
                    _ModifyBtnIcon = Utils.FitIcon(Resources.Icons.modify);

                return _ModifyBtnIcon;
            }
        }

        [AllowNull]
        private static Bitmap _RemoveBtnIcon = null;
        internal static Bitmap RemoveBtnIcon
        {
            get
            {
                if (null == _RemoveBtnIcon)
                    _RemoveBtnIcon = Utils.FitIcon(Resources.Icons.remove);

                return _RemoveBtnIcon;
            }
        }

        [AllowNull]
        private static Bitmap _ImportBtnIcon = null;
        internal static Bitmap ImportBtnIcon
        {
            get
            {
                if (null == _ImportBtnIcon)
                    _ImportBtnIcon = Utils.FitIcon(Resources.Icons.import);

                return _ImportBtnIcon;
            }
        }

        [AllowNull]
        private static Bitmap _ExportBtnIcon = null;
        internal static Bitmap ExportBtnIcon
        {
            get
            {
                if (null == _ExportBtnIcon)
                    _ExportBtnIcon = Utils.FitIcon(Resources.Icons.export);

                return _ExportBtnIcon;
            }
        }

        [AllowNull]
        private static Bitmap _UpdateBtnIcon = null;
        internal static Bitmap UpdateBtnIcon
        {
            get
            {
                if (null == _UpdateBtnIcon)
                    _UpdateBtnIcon = Utils.FitIcon(Resources.Icons.update);

                return _UpdateBtnIcon;
            }
        }

        [AllowNull]
        private static Bitmap _WebBtnIcon = null;
        internal static Bitmap WebBtnIcon
        {
            get
            {
                if (null == _WebBtnIcon)
                    _WebBtnIcon = Utils.FitIcon(Resources.Icons.web);

                return _WebBtnIcon;
            }
        }
    }
}
