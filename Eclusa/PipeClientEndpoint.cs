using System.IO.Pipes;
using System.Threading;

namespace Eclusa
{
    public class PipeClientEndpoint
    {
        private readonly object SenderSyncRoot = new();
        private readonly string m_PipeName;

        public PipeClientEndpoint(string clientPipeName)
        {
            m_PipeName = clientPipeName;
        }

        private void SendRequest(PipeRequest req)
        {
            PipeMessage ret = PipeMessageComError.Instance;
            lock (SenderSyncRoot)
            {
                // In case of a communication error,
                // retry a small number of times.
                for (int i = 0; i < 2; ++i)
                {
                    var resp = SendRequest(req.Request, out bool delivered);
                    if (resp.Type != MessageType.COM_ERROR)
                    {
                        ret = resp;
                        break;
                    }

                    if (!MayResend(req.Request.Type, delivered))
                        break;

                    Thread.Sleep(200);
                }
            }

            req.Response = ret;
        }

        /// <summary>
        /// Whether a request that got no answer may be sent again. One the service received may still be carried out, and
        /// carrying out a change twice is not harmless: a one-use key is already spent, and a wrong password would count
        /// twice. Only a request that was never delivered, or one that only reads, is repeated.
        /// </summary>
        internal static bool MayResend(MessageType type, bool delivered)
        {
            return !delivered || ((int)type < (int)MessageType.UNLOCK);
        }

        // delivered: the whole request was written to the service, whether or not an answer came.
        private PipeMessage SendRequest(PipeMessage msg, out bool delivered)
        {
            delivered = false;
            try
            {
                using var pipeClient = new NamedPipeClientStream(".", m_PipeName, PipeDirection.InOut, PipeOptions.WriteThrough, System.Security.Principal.TokenImpersonationLevel.Impersonation);
                pipeClient.Connect(1000);
                pipeClient.ReadMode = PipeTransmissionMode.Message;

                // Send command
                SerializationHelper.SerializeToPipe<PipeMessage>(pipeClient, msg);
                delivered = true;

                // Get response
                return SerializationHelper.DeserializeFromPipe<PipeMessage>(pipeClient, 35000, PipeMessageComError.Instance);
            }
            catch
            {
                return PipeMessageComError.Instance;
            }
        }

        public PipeRequest QueueMessage(PipeMessage msg)
        {
            var req = new PipeRequest(msg);
            SendRequest(req);
            return req;
        }
    }
}
