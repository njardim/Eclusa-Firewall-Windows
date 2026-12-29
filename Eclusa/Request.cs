using System;
using System.Threading;

namespace Eclusa
{
    public class PipeRequest
    {
        private PipeMessage? _Response;
        private object ResponseSyncRoot { get { return this; } }

        public PipeMessage Request { get; init; }
        public bool CallerIsAdmin { get; init; }

        // When the request was queued (Stopwatch ticks): the service logs one that waited long for its turn.
        public long QueuedAt { get; } = System.Diagnostics.Stopwatch.GetTimestamp();

        // Session of the IPC client as reported by the kernel for the pipe connection; null when unknown
        // or when the request originates inside the service itself.
        public uint? CallerSessionId { get; init; }

        // Process id of the IPC client as reported by the kernel for the pipe connection (never taken from the message);
        // null when unknown or when the request originates inside the service itself. The AutoLearn key is bound to it.
        public uint? CallerProcessId { get; init; }

        // True for requests that came in through the pipe from a controller, as opposed to ones the service makes itself.
        // Only these are checked against the password lock.
        public bool FromPipe { get; init; }
        public PipeMessage Response
        {
            get
            {
                lock (ResponseSyncRoot)
                {
                    while (_Response is null)
                    {
                        Monitor.Wait(ResponseSyncRoot);
                    }
                    return _Response;
                }
            }
            set
            {
                lock (ResponseSyncRoot)
                {
                    if (_Response is not null)
                        throw new InvalidOperationException("Repeated assignment to Response property is not allowed.");
                    _Response = value;
                    Monitor.Pulse(ResponseSyncRoot);
                }
            }
        }

        public void WaitResponse()
        {
            var _ = Response;
        }

        public PipeRequest(PipeMessage reqMsg, bool callerIsAdmin = false)
        {
            Request = reqMsg;
            CallerIsAdmin = callerIsAdmin;
        }
    }
}
