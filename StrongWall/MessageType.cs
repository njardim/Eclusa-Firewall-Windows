namespace StrongWall
{
    // Possible message types from controller to service
    public enum MessageType
    {
        // General responses
        INVALID_COMMAND,
        RESPONSE_ERROR,
        RESPONSE_LOCKED,
        COM_ERROR,

        // Read commands (>31)
        GET_SETTINGS = 32,
        GET_PROCESS_PATH,
        READ_FW_LOG,
        READ_AUTOLEARN_PROMPTS,
        IS_LOCKED,

        // Unprivileged write commands (>1023)
        UNLOCK = 1024,

        // Privileged write commands (>2047)
        MODE_SWITCH = 2048,
        REINIT,
        PUT_SETTINGS,
        LOCK,
        SET_PASSPHRASE,
        STOP_SERVICE,
        MINUTE_TIMER,
        REENUMERATE_ADDRESSES,
        // AutoLearn's Allow for one prompt. Numbered explicitly so that DATABASE_UPDATED keeps its value.
        AUTOLEARN_ALLOW = 2064,

        // Service-to-client messages
        DATABASE_UPDATED = 2056,

        // Service-to-service only (>4095). 4096 was the temporary exception of a child process, retired with child-process
        // inheritance; the others keep their numbers.
        RELOAD_WFP_FILTERS = 4097,
        DISPLAY_POWER_EVENT,
        QUEUE_WILDCARD_SCAN,
    }
}
