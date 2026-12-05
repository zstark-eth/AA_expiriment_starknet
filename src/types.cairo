use starknet::ContractAddress;
use starknet::account::Call as StarknetCall;

#[derive(Copy, Drop, Serde)]
    pub struct OutsideExecution {
        pub caller: ContractAddress, // who is allowed to send a transaction
        pub nonce: felt252, // safe from reentracy
        pub execute_after: u64,
        pub execute_before: u64,
        pub calls: Span<StarknetCall>
    }

#[derive(Drop, Serde, Copy, starknet::Store)]
    pub struct SessionKey{
        pub expires_at: u64,
        pub max_calls: u32,
        pub calls_used: u32,
        pub allowed_entrypoints_len: u32
    }

#[derive(Drop, Serde, Copy, starknet::Store)]
    pub struct SessionEntrypoint{
       pub target_contract: ContractAddress, // contract that we call, for example - USDC
       pub selector: felt252, // selector of contract that we call, for example - transfer
    }


#[derive(Drop, Serde, Copy, starknet::Store)]
    pub struct SpendingPolicy{
        pub is_configured: bool,
        pub max_per_call: u256,  // max amount per a call
        pub max_per_transaction: u256, // max amount of all transfers of this token in batch
        pub max_per_window: u256, 
        pub window_seconds: u64,
        pub window_start: u64,
        pub spent_in_window: u256
    }

#[derive(Drop, Serde)]
    pub struct Call{
        pub to: ContractAddress, // to token, for example dai
        pub selector: felt252, // what selector, for exemple - transfer
        pub calldata: Span<felt252> // arguments for selector fn 
    }

#[derive(Drop, PartialEq, Serde, Copy, starknet::Store)]
    pub enum RecoveryStatus{
        Active,
        Executed,
        #[default]
        Cancelled
    }

#[derive(Drop, Serde, Copy, starknet::Store)]
    pub struct RecoveryProposal{
        pub old_pub_key: felt252,
        pub new_pub_key: felt252,
        pub old_threshold: u32,
        pub new_threshold: u32,
        pub initiated_by: ContractAddress,
        pub created_at: u64,
        pub execute_after: u64,
        pub status: RecoveryStatus
    }

#[derive(Drop, Serde, starknet::Event)]
    pub struct RecoveryProposed{
        #[key]
        pub proposal_id: u64,
        #[key]
        pub initiated_by: ContractAddress,
        pub old_pub_key: felt252,
        pub new_pub_key: felt252,
        pub old_threshold: u32,
        pub new_threshold: u32,
        pub created_at: u64,
        pub execute_after: u64
    }

#[derive(Drop, Serde, Copy, starknet::Event)]
    pub struct RecoveryExecuted{
        #[key]
        pub proposal_id: u64,
        pub old_pub_key: felt252,
        pub new_pub_key: felt252,
        pub old_threshold: u32,
        pub new_threshold: u32,
        pub executed_at: u64,
        pub via_timelock: bool,
    }

#[derive(Drop, Serde, Copy, starknet::Event)]
    pub struct RecoveryCancelled{
        #[key]
        pub proposal_id: u64,
        pub cancelled_at: u64
    }

#[derive(Drop, Serde, Copy, starknet::Event)]
    pub struct GuardianAdded{
        #[key]
        pub guardian: ContractAddress
    }

#[derive(Drop, Serde, Copy, starknet::Event)]
    pub struct GuardianRemoved{
        #[key]
        pub guardian: ContractAddress
    }