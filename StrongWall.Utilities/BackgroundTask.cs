using System;
using System.Threading;
using System.Threading.Tasks;

namespace StrongWall.Utilities
{
    public sealed class BackgroundTask : Disposable
    {
        private CancellationTokenSource CancellationSource;
        private Task? UserTask;

        public BackgroundTask()
        {
            CancellationSource = new CancellationTokenSource();
            CancellationToken = CancellationSource.Token;
        }

        public CancellationToken CancellationToken { private set; get; }

        private void CancelTask(bool rearm)
        {
            try
            {
                CancellationSource.Cancel();
                UserTask?.GetAwaiter().GetResult();
            }
            catch
            {
                // The task is being abandoned. Cancellation (OperationCanceledException) is the expected outcome, and
                // any other failure of the abandoned work (e.g. a worker that posted to a control being disposed) must
                // neither escape into the caller -- typically a closing form -- nor skip the re-arm below, which used
                // to leave this instance holding a disposed CancellationTokenSource for good.
            }
            finally
            {
                try
                {
                    UserTask?.Dispose();
                }
                catch (InvalidOperationException)
                {
                    // Task not in a final state; nothing else to release.
                }
                UserTask = null;
                CancellationSource.Dispose();

                if (rearm)
                {
                    CancellationSource = new CancellationTokenSource();
                    CancellationToken = CancellationSource.Token;
                }
            }
        }

        public void CancelTask()
        {
            CancelTask(true);
        }

        public void Restart(Action action)
        {
            CancelTask(true);
            UserTask = Task.Run(action, CancellationToken);
        }

        protected override void Dispose(bool disposing)
        {
            if (IsDisposed)
                return;

            if (disposing)
                CancelTask(false);

            base.Dispose(disposing);
        }
    }
}
