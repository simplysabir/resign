use pinocchio::error::ProgramError;

/// Errors returned by the program. On-chain each one becomes
/// `ProgramError::Custom(code)`, where `code` is the number shown here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[repr(u32)]
pub enum ResignError {
    #[error("the instruction data is malformed")]
    InvalidInstructionData = 0,
    #[error("the signed intent is malformed")]
    InvalidIntent = 1,
    #[error("the intent was signed for a different program")]
    WrongProgram = 2,
    #[error("the intent was signed for a different wallet")]
    WrongWallet = 3,
    #[error("the intent was signed with a different key than the wallet's current key")]
    WrongKeyIndex = 4,
    #[error("the intent has expired")]
    IntentExpired = 5,
    #[error("the signature is not valid")]
    InvalidSignature = 6,
    #[error("the recipient account does not match the intent")]
    WrongRecipient = 7,
    #[error("the recipient cannot be the wallet itself")]
    RecipientIsWallet = 8,
    #[error("the transfer would leave the wallet below its rent-exempt minimum")]
    InsufficientFunds = 9,
    #[error("the account is not at the wallet address for this key")]
    WrongWalletAddress = 10,
    #[error("the wallet is already initialized")]
    WalletAlreadyInitialized = 11,
    #[error("the account is not an initialized wallet")]
    WalletNotInitialized = 12,
    #[error("an account that must be writable is read-only")]
    AccountNotWritable = 13,
    #[error("the wallet has used every key index")]
    KeyIndexExhausted = 14,
    #[error("a lamport balance would overflow")]
    LamportOverflow = 15,
}

impl From<ResignError> for ProgramError {
    fn from(error: ResignError) -> Self {
        ProgramError::Custom(error as u32)
    }
}
