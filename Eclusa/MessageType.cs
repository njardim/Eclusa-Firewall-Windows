namespace Eclusa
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
        // A controller gives back a key it no longer needs (see CallerKeys). Works only on the caller's own key.
        RELEASE_KEY,
        // An elevated tray that has nothing left to do hands over to one without elevation: the service starts that one in
        // the caller's session once the caller has exited. It refuses (RESPONSE_ERROR, and the tray stops asking) when there
        // is none to give way to: the session's user runs every program elevated and the tray is theirs (administrators
        // only; see EclusaController.HandBackIfIdle and EclusaDoctor.HasTrayToGiveWayTo).
        START_TRAY_AFTER_EXIT,
        // An elevated tray opens a web page or one of Eclusa's documents, or shows a file selected in its folder: the
        // service has it done as the user of the caller's session, without elevation, so that nothing the user's registry
        // names to open it runs elevated (administrators only; see OpenForUserTarget).
        OPEN_FOR_USER,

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
        // Applies the downloaded database that waits because it changes special exceptions in use (needs the password).
        APPLY_DATABASE_UPDATE = 2065,
        // An administrator's manual update check: opens Eclusa's own HTTPS rule to elevated Eclusa processes for a
        // few minutes; otherwise it lets only the service through (administrators only).
        SELF_UPDATE_WINDOW = 2066,
        // An administrator's reset of a forgotten password: sets a new one without the current one (administrators only).
        RESET_PASSPHRASE = 2067,
        // Adds the exceptions the user just chose in the tray or in Connections. Needs the one-use key given for that
        // action to that process (see KeyPurpose.TrayAction); never a password.
        ADD_EXCEPTIONS = 2068,

        // Service-to-client messages
        DATABASE_UPDATED = 2056,

        // Service-to-service only (>4095). 4096 was the temporary exception of a child process, retired with child-process
        // inheritance; the others keep their numbers.
        RELOAD_WFP_FILTERS = 4097,
        DISPLAY_POWER_EVENT,
        QUEUE_WILDCARD_SCAN,
        // The files of an automatic update check, downloaded in the background, for the service thread to install.
        UPDATE_DOWNLOADED,
    }
}
