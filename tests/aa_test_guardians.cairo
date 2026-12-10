use aa_experiment::RecoveryStatus;
use aa_experiment::AA;
use snforge_std::cheatcodes::execution_info::contract_address;

#[cfg(test)]
mod tests{
    use starknet::ContractAddress;
    use starknet::get_block_timestamp;
    use super::contract_address;
    use openzeppelin_account::account;
    use snforge_std::{start_cheat_transaction_hash, start_cheat_signature,
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_caller_address, stop_cheat_caller_address, 
    start_cheat_block_timestamp, cheat_caller_address, CheatSpan,
    spy_events, EventSpyAssertionsTrait};
    use snforge_std::signature::KeyPairTrait;
    use snforge_std::signature::SignerTrait;
    use snforge_std::signature::stark_curve::{StarkCurveKeyPairImpl, StarkCurveSignerImpl};
    use snforge_std::byte_array::try_deserialize_bytearray_error;
    use core::num::traits::Zero;
    use super::AA;
    
    use aa_experiment::interfaces::{IAccountManagementDispatcher, IAccountManagementDispatcherTrait, IAccountManagementSafeDispatcher,
    IAccountManagementSafeDispatcherTrait, IAccountDispatcher, IAccountDispatcherTrait, IAccountSafeDispatcher, IAccountSafeDispatcherTrait};
    
    use aa_experiment::Call;
    use super::RecoveryStatus;
    use aa_experiment::RecoveryProposal;
    
    #[test]
    fn test_changing_only_threshold(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();

        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let account = IAccountDispatcher { contract_address:  contract_address};

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        start_cheat_caller_address(contract_address, 0x1111);
        dispatcher.initiate_recovery(0, 0, 1);

        stop_cheat_caller_address(contract_address);
        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid recovery id");
        let recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
        assert!(recovery_proposal.old_pub_key == 0 && recovery_proposal.new_pub_key == 0, "Both of key arguments must be 0, for only threshold change mod");
        assert!(recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(recovery_proposal.initiated_by == 0x1111, "Invalid initiated guardian address");
        assert!(recovery_proposal.execute_after - recovery_proposal.created_at == 172800, "Invalid timer");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");

        let tx_hash = 0x123456;
        let (r_a, s_a) = key_pair_a.sign(tx_hash).unwrap();
        let (r_b, s_b) = key_pair_b.sign(tx_hash).unwrap();
        let signature = array![key_a_felt, r_a, s_a, key_b_felt, r_b, s_b].span();
        let call_val = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![1].span() };
        let call_exe = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![1].span() };
        let execute_after = recovery_proposal.execute_after;

        start_cheat_transaction_hash(contract_address, tx_hash);
        start_cheat_signature(contract_address, signature);
        stop_cheat_caller_address(contract_address);
        start_cheat_block_timestamp(contract_address, execute_after + 5);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        account.__validate__(array![call_val]);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        let mut spy = spy_events();
        account.__execute__(array![call_exe]);
        spy.assert_emitted( @array![(contract_address, AA::Event::RecoveryExecuted(aa_experiment::RecoveryExecuted { proposal_id: 1, old_pub_key: 0, new_pub_key: 0, old_threshold: 2, new_threshold: 1, executed_at: execute_after + 5, via_timelock: true } ))]);
        assert!(dispatcher.get_recovery_proposal(1).status == RecoveryStatus::Executed, "Invalid recovery status");
        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 0, "Invalid recovery id");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be owner");
        assert!(dispatcher.get_public_keys(key_b_felt), "must be owner");
        assert!(dispatcher.get_threshold() == 1, "Must be 1, after execution");
    } 

    #[test]
    fn test_changing_owner(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();

        // put calldata of constructor
        let constructor_calldata = array![2, 111, 222, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        start_cheat_caller_address(contract_address, 0x1111);
        dispatcher.initiate_recovery(111, 333, 2);
        stop_cheat_caller_address(contract_address);
        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid recovery id");
        let recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
        assert!(recovery_proposal.old_pub_key == 111 && recovery_proposal.new_pub_key == 333, "Invalid old and new key");
        assert!(recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(recovery_proposal.new_threshold == 2, "Invalid new threshold");
        assert!(recovery_proposal.initiated_by == 0x1111, "Invalid initiated guardian address");
        assert!(recovery_proposal.execute_after - recovery_proposal.created_at == 172800, "Invalid timer");
        assert!(dispatcher.get_public_keys(111), "must be still owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner until executing");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");

    } 

    #[test]
    fn test_approve_recovery(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let account = IAccountDispatcher { contract_address:  contract_address};

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        start_cheat_caller_address(contract_address, 0x1111);
        dispatcher.initiate_recovery(key_a_felt, 333, 1);

        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid recovery id");
        let recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
        assert!(recovery_proposal.old_pub_key == key_a_felt && recovery_proposal.new_pub_key == 333, "Invalid old and new key");
        assert!(recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(recovery_proposal.initiated_by == 0x1111, "Invalid initiated guardian address");
        assert!(recovery_proposal.execute_after - recovery_proposal.created_at == 172800, "Invalid timer");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner until executing");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        let tx_hash = 0x123456;
        let (r_a, s_a) = key_pair_a.sign(tx_hash).unwrap();
        let (r_b, s_b) = key_pair_b.sign(tx_hash).unwrap();
        let signature = array![key_a_felt, r_a, s_a, key_b_felt, r_b, s_b].span();
        let call_val = Call { to: contract_address, selector: selector!("approve_recovery"), calldata: array![1].span() };
        let call_exe = Call { to: contract_address, selector: selector!("approve_recovery"), calldata: array![1].span() };

        start_cheat_transaction_hash(contract_address, tx_hash);
        start_cheat_signature(contract_address, signature);
        stop_cheat_caller_address(contract_address);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        account.__validate__(array![call_val]);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        let mut spy = spy_events();
        let now = get_block_timestamp();
        account.__execute__(array![call_exe]);
        spy.assert_emitted( @array![(contract_address, AA::Event::RecoveryExecuted(aa_experiment::RecoveryExecuted {
                            proposal_id: 1,
                            old_pub_key: key_a_felt,
                            new_pub_key: 333,
                            old_threshold: 2,
                            new_threshold: 1,
                            executed_at: now,
                            via_timelock: false
                        }
        ))]);
        let executed_proposal = dispatcher.get_recovery_proposal(1);
        assert!(!dispatcher.get_public_keys(key_a_felt), "must be false, after executed");
        assert!(dispatcher.get_public_keys(key_b_felt), "Invalid pub key");
        assert!(dispatcher.get_public_keys(333), "Invalid pub key");
        assert!(dispatcher.get_threshold() == 1, "new threshold must be 1");
        assert!(executed_proposal.status == RecoveryStatus::Executed, "Invalid recovery status");
        assert!(dispatcher.get_active_recovery_id() == 0, "Must be zero after execution");
        assert!(recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(dispatcher.get_recovery_count() == 1, "Invalid recovery count");

    } 

    #[test]
    fn test_cancel_recovery(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let account = IAccountDispatcher { contract_address:  contract_address};

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        start_cheat_caller_address(contract_address, 0x1111);
        dispatcher.initiate_recovery(key_a_felt, 333, 1);
        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid recovery id");
        let recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
        assert!(recovery_proposal.old_pub_key == key_a_felt && recovery_proposal.new_pub_key == 333, "Invalid old and new key");
        assert!(recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(recovery_proposal.initiated_by == 0x1111, "Invalid initiated guardian address");
        assert!(recovery_proposal.execute_after - recovery_proposal.created_at == 172800, "Invalid timer");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner until executing");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        // random hash for test
        let tx_hash = 0x123456;
        let (r_a, s_a) = key_pair_a.sign(tx_hash).unwrap();
        let (r_b, s_b) = key_pair_b.sign(tx_hash).unwrap();
        let signature = array![key_a_felt, r_a, s_a, key_b_felt, r_b, s_b].span();
        let call_val = Call { to: contract_address, selector: selector!("cancel_recovery"), calldata: array![1].span() };
        let call_exe = Call { to: contract_address, selector: selector!("cancel_recovery"), calldata: array![1].span() };

        start_cheat_transaction_hash(contract_address, tx_hash);
        start_cheat_signature(contract_address, signature);
        stop_cheat_caller_address(contract_address);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        account.__validate__(array![call_val]);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        let mut spy = spy_events();
        account.__execute__(array![call_exe]);
        spy.assert_emitted( @array![(contract_address, AA::Event::RecoveryCancelled(aa_experiment::RecoveryCancelled { proposal_id: 1, cancelled_at: get_block_timestamp()} ))]);

        let cancelled_proposal = dispatcher.get_recovery_proposal(1);
        assert!(!dispatcher.get_public_keys(333), "must be false, after cancelled");
        assert!(dispatcher.get_public_keys(key_a_felt), "Invalid pub key");
        assert!(dispatcher.get_public_keys(key_b_felt), "Invalid pub key");
        assert!(dispatcher.get_threshold() == 2, "new threshold must be 2");
        assert!(dispatcher.get_active_recovery_id() == 0, "Must be zero after cancel");
        assert!(cancelled_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(cancelled_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(dispatcher.get_recovery_count() == 1, "Invalid recovery count");
        assert!(cancelled_proposal.status == RecoveryStatus::Cancelled, "Invalid recovery status");
    } 

    #[test]
    fn test_execute_recovery(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let account = IAccountDispatcher { contract_address:  contract_address};

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        start_cheat_caller_address(contract_address, 0x1111);
        let now = get_block_timestamp();
        let execute_after = now + 172800;
        dispatcher.initiate_recovery(key_a_felt, 333, 1);
        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid recovery id");
        let recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
        assert!(recovery_proposal.old_pub_key == key_a_felt && recovery_proposal.new_pub_key == 333, "Invalid old and new key");
        assert!(recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(recovery_proposal.initiated_by == 0x1111, "Invalid initiated guardian address");
        assert!(recovery_proposal.execute_after - recovery_proposal.created_at == 172800, "Invalid timer");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner until executing");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        // random hash for test
        let tx_hash = 0x123456;
        let (r_a, s_a) = key_pair_a.sign(tx_hash).unwrap();
        let (r_b, s_b) = key_pair_b.sign(tx_hash).unwrap();
        let signature = array![key_a_felt, r_a, s_a, key_b_felt, r_b, s_b].span();
        let call_val = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![1].span() };
        let call_exe = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![1].span() };

        start_cheat_transaction_hash(contract_address, tx_hash);
        start_cheat_signature(contract_address, signature);
        stop_cheat_caller_address(contract_address);
        start_cheat_block_timestamp(contract_address, execute_after + 5);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        account.__validate__(array![call_val]);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        let mut spy = spy_events();
        account.__execute__(array![call_exe]);
        spy.assert_emitted( @array![(
                    contract_address,
                    AA::Event::RecoveryExecuted(
                       aa_experiment::RecoveryExecuted {
                            proposal_id: 1,
                            old_pub_key: key_a_felt,
                            new_pub_key: 333,
                            old_threshold: 2,
                            new_threshold: 1,
                            executed_at: execute_after + 5,
                            via_timelock: true
                        }
                    )
                )]
        );
        let execute_proposal = dispatcher.get_recovery_proposal(1);
        assert!(!dispatcher.get_public_keys(key_a_felt), "must be false, after execution");
        assert!(dispatcher.get_public_keys(333), "Invalid pub key");
        assert!(dispatcher.get_public_keys(key_b_felt), "Invalid pub key");
        assert!(dispatcher.get_threshold() == 1, "new threshold must be 1");
        assert!(dispatcher.get_active_recovery_id() == 0, "Must be zero after cancel");
        assert!(execute_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(execute_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(dispatcher.get_recovery_count() == 1, "Invalid recovery count");
        assert!(execute_proposal.status == RecoveryStatus::Executed, "Invalid recovery status");
    } 

    #[feature("safe_dispatcher")]
    #[test]
    fn test_execute_recovery_before_timelock(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let account = IAccountDispatcher { contract_address:  contract_address};
        let safe_account = IAccountSafeDispatcher { contract_address: contract_address };

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        start_cheat_caller_address(contract_address, 0x1111);
        let now = get_block_timestamp();
        let execute_after = now + 172800;
        dispatcher.initiate_recovery(key_a_felt, 333, 1);
        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid recovery id");
        let recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
        assert!(recovery_proposal.old_pub_key == key_a_felt && recovery_proposal.new_pub_key == 333, "Invalid old and new key");
        assert!(recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(recovery_proposal.initiated_by == 0x1111, "Invalid initiated guardian address");
        assert!(recovery_proposal.execute_after - recovery_proposal.created_at == 172800, "Invalid timer");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner until executing");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        // random hash for test
        let tx_hash = 0x123456;
        let (r_a, s_a) = key_pair_a.sign(tx_hash).unwrap();
        let (r_b, s_b) = key_pair_b.sign(tx_hash).unwrap();
        let signature = array![key_a_felt, r_a, s_a, key_b_felt, r_b, s_b].span();
        let call_val = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![1].span() };
        let call_exe = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![1].span() };

        start_cheat_transaction_hash(contract_address, tx_hash);
        start_cheat_signature(contract_address, signature);
        stop_cheat_caller_address(contract_address);
        start_cheat_block_timestamp(contract_address, execute_after - 1);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        account.__validate__(array![call_val]);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        let exe_res = safe_account.__execute__(array![call_exe]);
        match exe_res {
            Result::Ok (_) => {
                assert!(false, "Transaction must be reverted");
            },
            Result::Err(_) => {}
        }
        let not_executed_proposal = dispatcher.get_recovery_proposal(1);
        assert!(!dispatcher.get_public_keys(333), "must be false, after cancelled");
        assert!(dispatcher.get_public_keys(key_a_felt), "Invalid pub key");
        assert!(dispatcher.get_public_keys(key_b_felt), "Invalid pub key");
        assert!(dispatcher.get_active_recovery_id() == 1, "Must be 1 before execution");
        assert!(not_executed_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(not_executed_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(dispatcher.get_threshold() == 2, "threshold must be 2");
        assert!(dispatcher.get_recovery_count() == 1, "Invalid recovery count");
        assert!(not_executed_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
    } 

    #[feature("safe_dispatcher")]
    #[test]
    fn test_cannot_execute_cancelled_recovery(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let account = IAccountDispatcher { contract_address:  contract_address};
        let safe_account = IAccountSafeDispatcher { contract_address: contract_address };

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        start_cheat_caller_address(contract_address, 0x1111);
        let now = get_block_timestamp();
        let execute_after = now + 172800;
        dispatcher.initiate_recovery(key_a_felt, 333, 1);
        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid recovery id");
        let recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
        assert!(recovery_proposal.old_pub_key == key_a_felt && recovery_proposal.new_pub_key == 333, "Invalid old and new key");
        assert!(recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(recovery_proposal.initiated_by == 0x1111, "Invalid initiated guardian address");
        assert!(recovery_proposal.execute_after - recovery_proposal.created_at == 172800, "Invalid timer");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner until executing");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        // random hash for test
        let tx_hash = 0x123456;
        let (r_a, s_a) = key_pair_a.sign(tx_hash).unwrap();
        let (r_b, s_b) = key_pair_b.sign(tx_hash).unwrap();
        let signature = array![key_a_felt, r_a, s_a, key_b_felt, r_b, s_b].span();
        let call_val = Call { to: contract_address, selector: selector!("cancel_recovery"), calldata: array![1].span() };
        let call_exe = Call { to: contract_address, selector: selector!("cancel_recovery"), calldata: array![1].span() };

        start_cheat_transaction_hash(contract_address, tx_hash);
        start_cheat_signature(contract_address, signature);
        stop_cheat_caller_address(contract_address);
        start_cheat_block_timestamp(contract_address, execute_after - 1);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        account.__validate__(array![call_val]);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        account.__execute__(array![call_exe]);
        let cancelled_proposal = dispatcher.get_recovery_proposal(1);
        assert!(!dispatcher.get_public_keys(333), "must be false, after cancelled");
        assert!(dispatcher.get_public_keys(key_a_felt), "Invalid pub key");
        assert!(dispatcher.get_public_keys(key_b_felt), "Invalid pub key");
        assert!(dispatcher.get_active_recovery_id() == 0, "Must be 0 after cancel");
        assert!(cancelled_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(cancelled_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(dispatcher.get_threshold() == 2, "threshold must be 2");
        assert!(dispatcher.get_recovery_count() == 1, "Invalid recovery count");
        assert!(cancelled_proposal.status == RecoveryStatus::Cancelled, "Invalid recovery status");
        let new_call_val = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![1].span() };
        let new_call_exe = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![1].span() };
        start_cheat_block_timestamp(contract_address, execute_after + 5);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        account.__validate__(array![new_call_val]);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        let res = safe_account.__execute__(array![new_call_exe]);
        match res {
            Result::Ok(_) => {
                assert!(false, "must be false");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "Invalid proposal id", "Unexpected revert reason");

            }
        }
        let new_cancelled_proposal = dispatcher.get_recovery_proposal(1);
        assert!(!dispatcher.get_public_keys(333), "must be false, after cancelled");
        assert!(dispatcher.get_public_keys(key_a_felt), "Invalid pub key");
        assert!(dispatcher.get_public_keys(key_b_felt), "Invalid pub key");
        assert!(dispatcher.get_active_recovery_id() == 0, "Must be 0 after cancel");
        assert!(new_cancelled_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(new_cancelled_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(dispatcher.get_threshold() == 2, "threshold must be 2");
        assert!(dispatcher.get_recovery_count() == 1, "Invalid recovery count");
        assert!(new_cancelled_proposal.status == RecoveryStatus::Cancelled, "Invalid recovery status");
    } 

    #[feature("safe_dispatcher")]
    #[test]
    fn test_cannot_execute_already_executed_recovery(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let account = IAccountDispatcher { contract_address:  contract_address};
        let safe_account = IAccountSafeDispatcher { contract_address: contract_address };

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        start_cheat_caller_address(contract_address, 0x1111);
        let now = get_block_timestamp();
        let execute_after = now + 172800;
        dispatcher.initiate_recovery(key_a_felt, 333, 1);
        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid recovery id");
        let recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
        assert!(recovery_proposal.old_pub_key == key_a_felt && recovery_proposal.new_pub_key == 333, "Invalid old and new key");
        assert!(recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(recovery_proposal.initiated_by == 0x1111, "Invalid initiated guardian address");
        assert!(recovery_proposal.execute_after - recovery_proposal.created_at == 172800, "Invalid timer");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner until executing");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        // random hash for test
        let tx_hash = 0x123456;
        let (r_a, s_a) = key_pair_a.sign(tx_hash).unwrap();
        let (r_b, s_b) = key_pair_b.sign(tx_hash).unwrap();
        let signature = array![key_a_felt, r_a, s_a, key_b_felt, r_b, s_b].span();
        let call_val = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![1].span() };
        let call_exe = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![1].span() };

        start_cheat_transaction_hash(contract_address, tx_hash);
        start_cheat_signature(contract_address, signature);
        stop_cheat_caller_address(contract_address);
        start_cheat_block_timestamp(contract_address, execute_after + 5);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        account.__validate__(array![call_val]);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        let mut spy = spy_events();
        account.__execute__(array![call_exe]);
        spy.assert_emitted( @array![(
                    contract_address,
                    AA::Event::RecoveryExecuted(
                       aa_experiment::RecoveryExecuted {
                            proposal_id: 1,
                            old_pub_key: key_a_felt,
                            new_pub_key: 333,
                            old_threshold: 2,
                            new_threshold: 1,
                            executed_at: execute_after + 5,
                            via_timelock: true
                        }
                    )
                )]
        );
        let executed_proposal = dispatcher.get_recovery_proposal(1);
        assert!(!dispatcher.get_public_keys(key_a_felt), "must be false, after cancelled");
        assert!(dispatcher.get_public_keys(333), "Invalid pub key");
        assert!(dispatcher.get_public_keys(key_b_felt), "Invalid pub key");
        assert!(dispatcher.get_active_recovery_id() == 0, "Must be 0 after execution");
        assert!(executed_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(executed_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(dispatcher.get_threshold() == 1, "threshold must be 1");
        assert!(dispatcher.get_recovery_count() == 1, "Invalid recovery count");
        assert!(executed_proposal.status == RecoveryStatus::Executed, "Invalid recovery status");
        let new_call_val = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![1].span() };
        let new_call_exe = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![1].span() };
        start_cheat_block_timestamp(contract_address, execute_after + 10);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        account.__validate__(array![new_call_val]);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        let res = safe_account.__execute__(array![new_call_exe]);
        match res {
            Result::Ok(_) => {
                assert!(false, "must be false");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "Invalid proposal id", "Unexpected revert reason");

            }
        }
        let after_error_proposal = dispatcher.get_recovery_proposal(1);
        assert!(!dispatcher.get_public_keys(key_a_felt), "must be false, after execution");
        assert!(dispatcher.get_public_keys(333), "Invalid pub key");
        assert!(dispatcher.get_public_keys(key_b_felt), "Invalid pub key");
        assert!(dispatcher.get_active_recovery_id() == 0, "Must be 0 after execution");
        assert!(after_error_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(after_error_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(dispatcher.get_threshold() == 1, "Invalid threshold");
        assert!(dispatcher.get_recovery_count() == 1, "Invalid recovery count");
        assert!(after_error_proposal.status == RecoveryStatus::Executed, "Invalid recovery status");
    } 

    #[feature("safe_dispatcher")]
    #[test]
    fn test_cannot_execute_invalid_recovery_id(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let account = IAccountDispatcher { contract_address:  contract_address};
        let safe_account = IAccountSafeDispatcher { contract_address: contract_address };

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        start_cheat_caller_address(contract_address, 0x1111);
        let now = get_block_timestamp();
        let execute_after = now + 172800;
        dispatcher.initiate_recovery(key_a_felt, 333, 1);
        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid recovery id");
        let recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
        assert!(recovery_proposal.old_pub_key == key_a_felt && recovery_proposal.new_pub_key == 333, "Invalid old and new key");
        assert!(recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(recovery_proposal.initiated_by == 0x1111, "Invalid initiated guardian address");
        assert!(recovery_proposal.execute_after - recovery_proposal.created_at == 172800, "Invalid timer");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner until executing");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        // random hash for test
        let tx_hash = 0x123456;
        let (r_a, s_a) = key_pair_a.sign(tx_hash).unwrap();
        let (r_b, s_b) = key_pair_b.sign(tx_hash).unwrap();
        let signature = array![key_a_felt, r_a, s_a, key_b_felt, r_b, s_b].span();
        let call_val = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![0].span() };
        let call_exe = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![0].span() };

        start_cheat_transaction_hash(contract_address, tx_hash);
        start_cheat_signature(contract_address, signature);
        stop_cheat_caller_address(contract_address);
        start_cheat_block_timestamp(contract_address, execute_after + 5);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        account.__validate__(array![call_val]);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        let res = safe_account.__execute__(array![call_exe]);
        match res {
            Result::Ok(_) => {
                assert!(false, "must be false");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "Invalid proposal id", "Unexpected revert reason");
            }
        }
        let new_recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(!dispatcher.get_public_keys(333), "must be false, before execution");
        assert!(dispatcher.get_public_keys(key_a_felt), "Invalid pub key");
        assert!(dispatcher.get_public_keys(key_b_felt), "Invalid pub key");
        assert!(dispatcher.get_active_recovery_id() == 1, "Must be 1 before execution");
        assert!(new_recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(new_recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(dispatcher.get_threshold() == 2, "threshold must be 2");
        assert!(dispatcher.get_recovery_count() == 1, "Invalid recovery count");
        assert!(new_recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
    } 

    #[feature("safe_dispatcher")]
    #[test]
    fn test_cannot_execute_nonexistent_recovery_id(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let account = IAccountDispatcher { contract_address:  contract_address};
        let safe_account = IAccountSafeDispatcher { contract_address: contract_address };

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        start_cheat_caller_address(contract_address, 0x1111);
        let now = get_block_timestamp();
        let execute_after = now + 172800;
        dispatcher.initiate_recovery(key_a_felt, 333, 1);
        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid recovery id");
        let recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
        assert!(recovery_proposal.old_pub_key == key_a_felt && recovery_proposal.new_pub_key == 333, "Invalid old and new key");
        assert!(recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(recovery_proposal.initiated_by == 0x1111, "Invalid initiated guardian address");
        assert!(recovery_proposal.execute_after - recovery_proposal.created_at == 172800, "Invalid timer");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner until executing");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        // random hash for test
        let tx_hash = 0x123456;
        let (r_a, s_a) = key_pair_a.sign(tx_hash).unwrap();
        let (r_b, s_b) = key_pair_b.sign(tx_hash).unwrap();
        let signature = array![key_a_felt, r_a, s_a, key_b_felt, r_b, s_b].span();
        let call_val = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![2].span() };
        let call_exe = Call { to: contract_address, selector: selector!("execute_recovery"), calldata: array![2].span() };

        start_cheat_transaction_hash(contract_address, tx_hash);
        start_cheat_signature(contract_address, signature);
        stop_cheat_caller_address(contract_address);
        start_cheat_block_timestamp(contract_address, execute_after + 5);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        account.__validate__(array![call_val]);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        let res = safe_account.__execute__(array![call_exe]);
        match res {
            Result::Ok(_) => {
                assert!(false, "must be false");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "Invalid proposal id", "Unexpected revert reason");
            }
        }
        let new_recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(!dispatcher.get_public_keys(333), "must be false, before execution");
        assert!(dispatcher.get_public_keys(key_a_felt), "Invalid pub key");
        assert!(dispatcher.get_public_keys(key_b_felt), "Invalid pub key");
        assert!(dispatcher.get_active_recovery_id() == 1, "Must be 1 before execution");
        assert!(new_recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(new_recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(dispatcher.get_threshold() == 2, "threshold must be 2");
        assert!(dispatcher.get_recovery_count() == 1, "Invalid recovery count");
        assert!(new_recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
    } 

    #[feature("safe_dispatcher")]
    #[test]
    fn test_cannot_initiate_recovery_when_another_is_active(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let safe_dispatcher = IAccountManagementSafeDispatcher { contract_address: contract_address };

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        start_cheat_caller_address(contract_address, 0x1111);
        dispatcher.initiate_recovery(key_a_felt, 333, 1);
        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid recovery id");
        let recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
        assert!(recovery_proposal.old_pub_key == key_a_felt && recovery_proposal.new_pub_key == 333, "Invalid old and new key");
        assert!(recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(recovery_proposal.initiated_by == 0x1111, "Invalid initiated guardian address");
        assert!(recovery_proposal.execute_after - recovery_proposal.created_at == 172800, "Invalid timer");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner until executing");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        let res = safe_dispatcher.initiate_recovery(key_b_felt, 444, 1);
        match res{
            Result::Ok(_) => {
                assert!(false, "must be reverted");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "Recovery must not be active", "Unexpected revert reason");
            }
        }
        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid recovery id");
        assert!(dispatcher.get_recovery_proposal(1).status == RecoveryStatus::Active, "Status must be active");
    } 

    #[feature("safe_dispatcher")]
    #[test]
    fn test_cannot_initiate_recovery_with_wrong_threshold(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let safe_dispatcher = IAccountManagementSafeDispatcher { contract_address: contract_address };

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        start_cheat_caller_address(contract_address, 0x1111);
        let res = safe_dispatcher.initiate_recovery(key_b_felt, 333, 0);
        match res{
            Result::Ok(_) => {
                assert!(false, "must be reverted");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "Invalid threshold num", "Unexpected revert reason");
            }
        }

        assert!(dispatcher.get_recovery_count() == 0, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 0, "Invalid recovery id");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(dispatcher.get_public_keys(key_b_felt), "must be owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        let new_res = safe_dispatcher.initiate_recovery(0, 0, 3);
        match new_res{
            Result::Ok(_) => {
                assert!(false, "must be reverted");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "Invalid threshold num", "Unexpected revert reason");
            }
        }
        assert!(dispatcher.get_recovery_count() == 0, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 0, "Invalid recovery id");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(dispatcher.get_public_keys(key_b_felt), "must be owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
    } 

    #[feature("safe_dispatcher")]
    #[test]
    fn test_cannot_initiate_recovery_with_invalid_keys(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let safe_dispatcher = IAccountManagementSafeDispatcher { contract_address: contract_address };

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        start_cheat_caller_address(contract_address, 0x1111);
        let res = safe_dispatcher.initiate_recovery(999, 333, 1);
        match res{
            Result::Ok(_) => {
                assert!(false, "must be reverted");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "old_pub_key doesn't exist", "Unexpected revert reason");
            }
        }

        assert!(dispatcher.get_recovery_count() == 0, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 0, "Invalid recovery id");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(dispatcher.get_public_keys(key_b_felt), "must be owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        let new_res = safe_dispatcher.initiate_recovery(key_a_felt, key_b_felt, 1);
        match new_res{
            Result::Ok(_) => {
                assert!(false, "must be reverted");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "new_pub_key mustn't exist", "Unexpected revert reason");
            }
        }
        assert!(dispatcher.get_recovery_count() == 0, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 0, "Invalid recovery id");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(dispatcher.get_public_keys(key_b_felt), "must be owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        let new_res = safe_dispatcher.initiate_recovery(0, 333, 1);
        match new_res{
            Result::Ok(_) => {
                assert!(false, "must be reverted");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "old_pub_key doesn't exist", "Unexpected revert reason");
            }
        }
        assert!(dispatcher.get_recovery_count() == 0, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 0, "Invalid recovery id");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(dispatcher.get_public_keys(key_b_felt), "must be owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        let new_res = safe_dispatcher.initiate_recovery(key_a_felt, 0, 1);
        match new_res{
            Result::Ok(_) => {
                assert!(false, "must be reverted");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "old_pub_key doesn't exist", "Unexpected revert reason");
            }
        }
        assert!(dispatcher.get_recovery_count() == 0, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 0, "Invalid recovery id");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(dispatcher.get_public_keys(key_b_felt), "must be owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
    } 

    #[test]
    fn test_remove_guardian_cancels_active_recovery(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let account = IAccountDispatcher { contract_address:  contract_address};
        let guard_address: ContractAddress = 0x1111;

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(guard_address);
        start_cheat_caller_address(contract_address, guard_address);

        dispatcher.initiate_recovery(key_a_felt, 333, 1);

        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid recovery id");
        let recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
        assert!(recovery_proposal.old_pub_key == key_a_felt && recovery_proposal.new_pub_key == 333, "Invalid old and new key");
        assert!(recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(recovery_proposal.initiated_by == guard_address, "Invalid initiated guardian address");
        assert!(recovery_proposal.execute_after - recovery_proposal.created_at == 172800, "Invalid timer");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner until executing");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        let tx_hash = 0x123456;
        let (r_a, s_a) = key_pair_a.sign(tx_hash).unwrap();
        let (r_b, s_b) = key_pair_b.sign(tx_hash).unwrap();
        let signature = array![key_a_felt, r_a, s_a, key_b_felt, r_b, s_b].span();
        let call_val = Call { to: contract_address, selector: selector!("remove_guardian"), calldata: array![0x1111].span() };
        let call_exe = Call { to: contract_address, selector: selector!("remove_guardian"), calldata: array![0x1111].span() };

        start_cheat_transaction_hash(contract_address, tx_hash);
        start_cheat_signature(contract_address, signature);
        stop_cheat_caller_address(contract_address);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        account.__validate__(array![call_val]);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        let mut spy = spy_events();
        let now = get_block_timestamp();
        account.__execute__(array![call_exe]);
        spy.assert_emitted( @array![(contract_address, AA::Event::GuardianRemoved(aa_experiment::GuardianRemoved { guardian:  guard_address} ))]);
        spy.assert_emitted( @array![(contract_address, AA::Event::RecoveryCancelled(aa_experiment::RecoveryCancelled { proposal_id: 1, cancelled_at: now}))]);

        let new_proposal = dispatcher.get_recovery_proposal(1);
        assert!(!dispatcher.get_is_guardian(guard_address), "Guardian must be removed");
        let mut is_in_arr = false;
        let mut i = 0;
        let guardian_arr = dispatcher.get_guardians_arr();
        while i < guardian_arr.len(){
            if(*guardian_arr.at(i) == guard_address){
                is_in_arr = true;
                break;
            }
            i += 1;
        };
        assert!(!is_in_arr, "Removed guardian must not be in guardians arr");
        assert!(!dispatcher.get_public_keys(333), "must be false, after removing");
        assert!(dispatcher.get_public_keys(key_b_felt), "Invalid pub key");
        assert!(dispatcher.get_public_keys(key_a_felt), "Invalid pub key");
        assert!(new_proposal.status == RecoveryStatus::Cancelled, "Invalid recovery status");
        assert!(dispatcher.get_active_recovery_id() == 0, "Must be zero after execution");
        assert!(new_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(new_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(dispatcher.get_recovery_count() == 1, "Invalid recovery count");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, after cancel");

    } 

    #[test]
    fn test_remove_another_guardian_does_not_cancels_active_recovery(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let account = IAccountDispatcher { contract_address:  contract_address};

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        dispatcher.add_guardian(0x2222);
        start_cheat_caller_address(contract_address, 0x1111);

        dispatcher.initiate_recovery(key_a_felt, 333, 1);

        assert!(dispatcher.get_recovery_count() == 1, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid recovery id");
        let recovery_proposal: RecoveryProposal = dispatcher.get_recovery_proposal(1);
        assert!(recovery_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
        assert!(recovery_proposal.old_pub_key == key_a_felt && recovery_proposal.new_pub_key == 333, "Invalid old and new key");
        assert!(recovery_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(recovery_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(recovery_proposal.initiated_by == 0x1111, "Invalid initiated guardian address");
        assert!(recovery_proposal.execute_after - recovery_proposal.created_at == 172800, "Invalid timer");
        assert!(dispatcher.get_public_keys(key_a_felt), "must be still owner");
        assert!(!dispatcher.get_public_keys(333), "mustn't be an owner until executing");
        assert!(dispatcher.get_threshold() == 2, "Must be still 2, before 'execute after'");
        let tx_hash = 0x123456;
        let (r_a, s_a) = key_pair_a.sign(tx_hash).unwrap();
        let (r_b, s_b) = key_pair_b.sign(tx_hash).unwrap();
        let signature = array![key_a_felt, r_a, s_a, key_b_felt, r_b, s_b].span();
        let call_val = Call { to: contract_address, selector: selector!("remove_guardian"), calldata: array![0x2222].span() };
        let call_exe = Call { to: contract_address, selector: selector!("remove_guardian"), calldata: array![0x2222].span() };

        start_cheat_transaction_hash(contract_address, tx_hash);
        start_cheat_signature(contract_address, signature);
        stop_cheat_caller_address(contract_address);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        account.__validate__(array![call_val]);
        cheat_caller_address(contract_address, Zero::zero(), CheatSpan::TargetCalls(1));
        let mut spy = spy_events();
        account.__execute__(array![call_exe]);
        spy.assert_emitted( @array![(contract_address, AA::Event::GuardianRemoved(aa_experiment::GuardianRemoved { guardian:  0x2222} ))]);

        let new_proposal = dispatcher.get_recovery_proposal(1);
        assert!(!dispatcher.get_is_guardian(0x2222), "Guardian must be removed");
        let mut is_in_arr = false;
        let mut is_in_arr_1 = false;
        let mut i = 0;
        let mut j  = 0;
        let guardian_arr = dispatcher.get_guardians_arr();
        while i < guardian_arr.len(){
            if(*guardian_arr.at(i) == 0x2222){
                is_in_arr = true;
                break;
            }
            i += 1;
        };
        while j < guardian_arr.len(){
            if(*guardian_arr.at(j) == 0x1111){
                is_in_arr_1 = true;
                break;
            }
            j += 1;
        };
        assert!(!is_in_arr, "Removed guardian must not be in guardians arr");
        assert!(is_in_arr_1, "not removed guardian must be in guardians arr");
        assert!(new_proposal.status == RecoveryStatus::Active, "Invalid recovery status");
        assert!(dispatcher.get_active_recovery_id() == 1, "Invalid active recovery id");
        assert!(new_proposal.old_threshold == 2, "Invalid old threshold");
        assert!(new_proposal.new_threshold == 1, "Invalid new threshold");
        assert!(dispatcher.get_recovery_count() == 1, "Invalid recovery count");
        assert!(dispatcher.get_threshold() == 2, "Invalid actual threshold");

    } 

    #[feature("safe_dispatcher")]
     #[test]
    fn test_add_guardian_invalid_cases(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let safe_dispatcher = IAccountManagementSafeDispatcher { contract_address: contract_address };

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        let res_1 = safe_dispatcher.add_guardian(0x1111);

        match res_1 {
            Result::Ok(_) => {
                assert!(false, "res_1 must be reverted");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "Guardian is already exist", "Unexpected revert reason");
            }
        }
       assert!(dispatcher.get_is_guardian(0x1111), "must be guardian");
       assert!(dispatcher.get_guardians_arr().len() == 1, "Only 1 guardian must exist");

       let res_2 = safe_dispatcher.add_guardian(Zero::zero());

       match res_2 {
            Result::Ok(_) => {
                assert!(false, "res_2 must be reverted");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "Invalid address for guardian", "Unexpected revert reason");
            }
       }
       assert!(dispatcher.get_is_guardian(0x1111), "must be guardian");
       assert!(dispatcher.get_guardians_arr().len() == 1, "Only 1 guardian must exist");
       dispatcher.add_guardian(0x2222);
       dispatcher.add_guardian(0x3333);
       dispatcher.add_guardian(0x4444);
       dispatcher.add_guardian(0x5555);
       dispatcher.add_guardian(0x6666);
       dispatcher.add_guardian(0x7777);
       dispatcher.add_guardian(0x8888);
       dispatcher.add_guardian(0x9999);
       dispatcher.add_guardian(0x1010);
       let res_3 = safe_dispatcher.add_guardian(1212);

       match res_3 {
            Result::Ok(_) => {
                assert!(false, "res_3 must be reverted");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "Guardian limit reached: 10", "Unexpected revert reason");
            }
       }
       assert!(dispatcher.get_is_guardian(0x1111), "must be guardian");
       assert!(dispatcher.get_is_guardian(0x2222), "must be guardian");
       assert!(dispatcher.get_is_guardian(0x3333), "must be guardian");
       assert!(dispatcher.get_is_guardian(0x4444), "must be guardian");
       assert!(dispatcher.get_is_guardian(0x5555), "must be guardian");
       assert!(dispatcher.get_is_guardian(0x6666), "must be guardian");
       assert!(dispatcher.get_is_guardian(0x7777), "must be guardian");
       assert!(dispatcher.get_is_guardian(0x8888), "must be guardian");
       assert!(dispatcher.get_is_guardian(0x9999), "must be guardian");
       assert!(dispatcher.get_is_guardian(0x1010), "must be guardian");
       assert!(dispatcher.get_guardians_arr().len() == 10, "Only 10 guardian must exist");
    } 

    #[feature("safe_dispatcher")]
    #[test]
    fn test_non_guardian_cannot_initiate_recovery(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let key_pair_a = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
        let key_pair_b = KeyPairTrait::<felt252, felt252>::from_secret_key(9384759);
      
        let key_a_felt = key_pair_a.public_key;
        let key_b_felt = key_pair_b.public_key;
        // put calldata of constructor
        let constructor_calldata = array![2, key_a_felt, key_b_felt, 2];
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        
        let dispatcher = IAccountManagementDispatcher { contract_address: contract_address };
        let safe_dispatcher = IAccountManagementSafeDispatcher { contract_address: contract_address };

        start_cheat_caller_address(contract_address, contract_address);
        /// 0x1111 is first owner's address as a guardian, for example
        dispatcher.add_guardian(0x1111);
        start_cheat_caller_address(contract_address, 0x2345);
        let res = safe_dispatcher.initiate_recovery(key_a_felt, 333, 1);
        match res{
            Result::Ok(_) => {
                assert!(false, "must be reverted");
            },
            Result::Err(panic_data) => {
                let error = try_deserialize_bytearray_error(panic_data.span()).expect('Wrong panic format');
                assert!(error == "Only guardians call allowed", "Unexpected revert reason");
            }
        }
        assert!(dispatcher.get_recovery_count() == 0, "Invalid num of recovery count");
        assert!(dispatcher.get_active_recovery_id() == 0, "Invalid recovery id");
        assert!(dispatcher.get_guardians_arr().len() == 1, "Invalid guardians arr len");
        assert!(!dispatcher.get_public_keys(333), "Musn't be owner");
    } 



}