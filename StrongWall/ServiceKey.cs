using System;

namespace StrongWall
{
    /// <summary>
    /// A key the service gave this controller against the password, for one purpose (see <see cref="KeyPurpose"/>).
    /// Disposing it gives it back, so that it does not outlive the action or window it was asked for.
    /// </summary>
    public sealed class ServiceKey : IDisposable
    {
        private readonly Controller _service;

        internal ServiceKey(Controller service, string value)
        {
            _service = service;
            Value = value;
        }

        internal string? Value { get; private set; }

        /// <summary>The service used the key up: there is nothing to give back.</summary>
        internal void MarkUsed()
        {
            Value = null;
        }

        public void Dispose()
        {
            if (Value is null)
                return;
            _service.ReleaseKey(Value);
            Value = null;
        }
    }
}
