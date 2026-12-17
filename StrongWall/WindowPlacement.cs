using System;
using System.Drawing;
using System.Runtime.Serialization;
using System.Windows.Forms;

namespace StrongWall
{
    /// <summary>Saved position, size and maximized state of a window, in screen pixels.</summary>
    [DataContract(Namespace = "http://schemas.datacontract.org/2004/07/PKSoft")]
    public sealed class SavedWindowPlacement
    {
        [DataMember]
        public int X;
        [DataMember]
        public int Y;
        [DataMember]
        public int Width;
        [DataMember]
        public int Height;
        [DataMember(EmitDefaultValue = false)]
        public bool Maximized;
    }

    /// <summary>
    /// Remembers where a window was and puts it back there the next time it opens. Used by the windows that have no
    /// dedicated layout fields in <see cref="ControllerSettings"/>. Resizable windows also keep their size and
    /// maximized state; fixed-size dialogs keep only their position. A minimized state is never restored.
    /// </summary>
    internal static class WindowPlacement
    {
        internal static void Remember(Form form, string key)
        {
            if (form is null)
                throw new ArgumentNullException(nameof(form));
            if (string.IsNullOrEmpty(key))
                throw new ArgumentException("A placement key is required.", nameof(key));

            form.Load += (_, _) => Restore(form, key);
            form.FormClosing += (_, _) => Store(form, key);
        }

        internal static bool IsResizable(Form form)
        {
            return (form.FormBorderStyle == FormBorderStyle.Sizable) || (form.FormBorderStyle == FormBorderStyle.SizableToolWindow);
        }

        private static void Restore(Form form, string key)
        {
            // Null when a window is shown outside the controller (e.g. the password prompt of the uninstaller).
            var placements = ActiveConfig.Controller?.WindowPlacements;
            if ((placements is null)
                || !placements.TryGetValue(key, out SavedWindowPlacement? saved)
                || (saved is null)
                || (saved.Width <= 0)
                || (saved.Height <= 0))
            {
                return;
            }

            bool resizable = IsResizable(form);
            if (resizable)
            {
                form.Size = new Size(
                    Math.Max(saved.Width, form.MinimumSize.Width),
                    Math.Max(saved.Height, form.MinimumSize.Height));
            }

            form.Location = new Point(saved.X, saved.Y);
            Utils.FixupFormPosition(form);

            if (saved.Maximized && resizable && form.MaximizeBox)
                form.WindowState = FormWindowState.Maximized;
        }

        private static void Store(Form form, string key)
        {
            ControllerSettings? controller = ActiveConfig.Controller;
            if (controller is null)
                return;

            try
            {
                Rectangle bounds = (form.WindowState == FormWindowState.Normal) ? form.Bounds : form.RestoreBounds;
                if ((bounds.Width <= 0) || (bounds.Height <= 0))
                    return;

                controller.WindowPlacements ??= new();
                controller.WindowPlacements[key] = new SavedWindowPlacement
                {
                    X = bounds.X,
                    Y = bounds.Y,
                    Width = bounds.Width,
                    Height = bounds.Height,
                    Maximized = (form.WindowState == FormWindowState.Maximized)
                };
                controller.Save();
            }
            catch
            {
                // Losing a window position must never break closing the window.
            }
        }
    }
}
