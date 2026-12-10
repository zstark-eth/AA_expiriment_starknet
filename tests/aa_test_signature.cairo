use snforge_std::cheatcodes::execution_info::contract_address;

#[cfg(test)]
mod tests{
    use openzeppelin_account::utils::signature;
    use super::contract_address;
    use openzeppelin_account::account;
    use snforge_std::start_cheat_signature;
    use snforge_std::{start_cheat_transaction_hash,
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_caller_address, stop_cheat_caller_address};
    use snforge_std::signature::KeyPairTrait;
    use snforge_std::signature::SignerTrait;
    use snforge_std::signature::stark_curve::{StarkCurveKeyPairImpl, StarkCurveSignerImpl};
    use core::num::traits::Zero;
    
    use aa_experiment::interfaces::IAccountManagementDispatcher;
    use aa_experiment::interfaces::IAccountManagementDispatcherTrait;
    use aa_experiment::interfaces::IAccountDispatcher;
    use aa_experiment::interfaces::IAccountDispatcherTrait;
    use aa_experiment::interfaces::IAccountSafeDispatcher;
    use aa_experiment::interfaces::IAccountSafeDispatcherTrait;
    use aa_experiment::interfaces::ISRC5Dispatcher;
    use aa_experiment::interfaces::ISRC5DispatcherTrait;
 
    
    use aa_experiment::SessionEntrypoint;
    use aa_experiment::Call;
    use aa_experiment::mock::{IMockERC20Dispatcher, IMockERC20DispatcherTrait};




    #[test]
    fn test_checking_multisig() {
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        // put calldata of constructor, first element is len of array [1, 2, 3, 4]
        let constructor_calldata = array![4, 1, 2, 3, 4, 4];

        // deploy AA and get address
        let (contract_address, _) = contract
            .deploy(@constructor_calldata)
            .unwrap();

        // create dispatcher
        let dispatcher = IAccountManagementDispatcher {
            contract_address,
        };

        assert!(dispatcher.get_public_keys(1), "There isn't this key in multisig allow");
        assert!(dispatcher.get_public_keys(2), "There isn't this key in multisig allow");
        assert!(dispatcher.get_public_keys(3), "There isn't this key in multisig allow");
        assert!(dispatcher.get_public_keys(4), "There isn't this key in multisig allow");
        assert!(!dispatcher.get_public_keys(5), "There isn't this key in multisig allow");
        assert!(!dispatcher.get_public_keys(6), "There isn't this key in multisig allow");

        assert!(dispatcher.get_threshold() != 3, "musn't be equal");
        assert!(dispatcher.get_threshold() == 4, "must be 4");
        assert!(dispatcher.get_threshold() != 5, "musn't be equal");
    }

    #[test]
    fn test_checking_multisig_same_keys() {
        let contract = declare("aa_experiment::AA").unwrap().contract_class();

        let constructor_calldata = array![3, 1, 1, 2, 2];

        let deploy_result = contract.deploy(@constructor_calldata);

        assert!(deploy_result.is_err(), "deployment must fail");
    }

    #[test]
    fn test_validate_and_execute_together_with_session_key_and_spending_policy(){
    
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let mock = declare("MockERC20").unwrap().contract_class();

        // put calldata of constructor
        let constructor_calldata = array![3, 1, 2, 3, 2];
    
        // deploy AA and get address
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        let (usdc, _) = mock.deploy(@array![]).unwrap();

        // create dispatcher
        let dispatcher = IAccountManagementDispatcher {contract_address,};
        let account = IAccountDispatcher { contract_address:  contract_address};
        let mock_dispatcher_usdc = IMockERC20Dispatcher { contract_address: usdc };
        mock_dispatcher_usdc.mint(contract_address, 100000000_u256);
    
        // creating pair where 1234567 is testing private key, not real
        let key_pair = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
    
        //getting its public key, hash and start cheating
        let key_felt = key_pair.public_key;
        let tx_hash = 0x123456;
        let (r, s) = key_pair.sign(tx_hash).unwrap();
        let session_contract_a = SessionEntrypoint{target_contract: usdc, selector: selector!("transfer")};
        let call = Call { to: usdc, selector: selector!("transfer"), calldata: array![0x02034, 3000000, 0].span()};
        let call_1 = Call { to: usdc, selector: selector!("transfer"), calldata: array![0x02034, 3000000, 0].span()};

        let signature = array![key_felt, r, s].span();

        start_cheat_caller_address(contract_address, contract_address);
        dispatcher.add_session_key(key_felt, 36000, 4, array![session_contract_a]);
        dispatcher.set_spending_policy(key_felt, usdc, 10000000, 20000000, 30000000, 20000);
        stop_cheat_caller_address(contract_address);

        start_cheat_transaction_hash(contract_address, tx_hash);
        start_cheat_signature(contract_address, signature);
        start_cheat_caller_address(contract_address, Zero::zero());
        let validate_res = account.__validate__(array![call]);
        assert!(validate_res == starknet::VALIDATED, "not validated");
        assert!(dispatcher.get_session_key(key_felt).calls_used == 1, "calls used must be 1 after validating");
        account.__execute__(array![call_1]);
        assert!(dispatcher.get_session_key(key_felt).calls_used == 1, "calls used must be 1 after execution");

        assert!(mock_dispatcher_usdc.balance_of(0x02034) == 3000000, "Invalid recipient balance");
        assert!(mock_dispatcher_usdc.balance_of(contract_address) == 100000000 - 3000000, "Invalid recipient balance");
        let usdc_policy = dispatcher.get_spending_policy(key_felt, usdc);

        assert!(usdc_policy.spent_in_window == 3000000, "USDC spending not recorded");

    }

    #[feature("safe_dispatcher")]
    #[test]
    fn test_validate_with_rejected_execution(){
    
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let mock = declare("MockERC20").unwrap().contract_class();

        // put calldata of constructor
        let constructor_calldata = array![3, 1, 2, 3, 2];
    
        // deploy AA and get address
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();
        let (usdc, _) = mock.deploy(@array![]).unwrap();

        // create dispatcher
        let dispatcher = IAccountManagementDispatcher {contract_address,};
        let account = IAccountDispatcher { contract_address:  contract_address};
        let account_safe = IAccountSafeDispatcher { contract_address:  contract_address};

        let mock_dispatcher_usdc = IMockERC20Dispatcher { contract_address: usdc };
        mock_dispatcher_usdc.mint(contract_address, 1000000_u256);
    
        // creating pair where 1234567 is testing private key, not real
        let key_pair = KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);
    
        //getting its public key, hash and start cheating
        let key_felt = key_pair.public_key;
        let tx_hash = 0x123456;
        let (r, s) = key_pair.sign(tx_hash).unwrap();
        let session_contract_a = SessionEntrypoint{target_contract: usdc, selector: selector!("transfer")};
        let call = Call { to: usdc, selector: selector!("transfer"), calldata: array![0x02034, 3000000, 0].span()};
        let call_1 = Call { to: usdc, selector: selector!("transfer"), calldata: array![0x02034, 3000000, 0].span()};

        let signature = array![key_felt, r, s].span();

        start_cheat_caller_address(contract_address, contract_address);
        dispatcher.add_session_key(key_felt, 36000, 4, array![session_contract_a]);
        dispatcher.set_spending_policy(key_felt, usdc, 4000000, 8000000, 10000000, 20000);
        stop_cheat_caller_address(contract_address);

        start_cheat_transaction_hash(contract_address, tx_hash);
        start_cheat_signature(contract_address, signature);
        start_cheat_caller_address(contract_address, Zero::zero());
        let validate_res = account.__validate__(array![call]);
        assert!(validate_res == starknet::VALIDATED, "not validated");
        assert!(dispatcher.get_session_key(key_felt).calls_used == 1, "calls used must be 1 after validating");
        let execute_res = account_safe.__execute__(array![call_1]);
        
        match execute_res{
            Result::Ok(_) => {
                assert!(false, "Execution should have failed")
            },
            Result::Err(_) => {}
        }
        assert!(dispatcher.get_session_key(key_felt).calls_used == 1, "calls used must be 1 after execution");
        let usdc_policy = dispatcher.get_spending_policy(key_felt, usdc);
        assert!(usdc_policy.spent_in_window == 0, "USDC spending not recorded");
        assert!(mock_dispatcher_usdc.balance_of(contract_address) == 1000000, "balance of aa must be 1 USDC");
        assert!(mock_dispatcher_usdc.balance_of(0x02034) == 0, "balance of 0x02034 must be 0 USDC");

    }

    #[test]
    fn test_checking_src_5(){
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        let constructor_calldata = array![3, 1, 2, 3, 2];

        let (_contract_address, _) = contract.deploy(@constructor_calldata).unwrap();

        let dispatcher = ISRC5Dispatcher { contract_address: _contract_address};
        assert!(dispatcher.supports_interface(0x3f918d17e5ee77373b56385708f855659a07f75997f365cf87748628532a055), "SRC-5 must be supported");
        assert!(dispatcher.supports_interface(0x2ceccef7f994940b3962a6c67e0ba4fcd37df7d131417c604f91e03caecc1cd), "SRC-6 must be supported");
        assert!(!dispatcher.supports_interface(0x92980948032ab3843874da9483284092804eb498493849389483984bdc345), "Unknown interface must not be supported");
    }

    #[test]
    fn test_checking_multisig_with_is_valid_signature(){
        let key_pair_a =
        KeyPairTrait::<felt252, felt252>::from_secret_key(1234567);

        let key_pair_b =
        KeyPairTrait::<felt252, felt252>::from_secret_key(2987235);

        let key_felt_a = key_pair_a.public_key;
        let key_felt_b = key_pair_b.public_key;
       
        let contract = declare("aa_experiment::AA").unwrap().contract_class();
        // put calldata of constructor
        let constructor_calldata = array![2, key_felt_a, key_felt_b, 2];

        // deploy AA and get address
        let (contract_address, _) = contract.deploy(@constructor_calldata).unwrap();

        let account = IAccountDispatcher { contract_address:  contract_address};

        let tx_hash = 0x123456;
        let (r_a, s_a) = key_pair_a.sign(tx_hash).unwrap();
        let (r_b, s_b) = key_pair_b.sign(tx_hash).unwrap();
        let (r_wrong, s_wrong) = key_pair_b.sign(0x483782).unwrap();

        

        let signature = array![key_felt_a, r_a, s_a, key_felt_b, r_b, s_b];
        let is_valid_sig = account.is_valid_signature(tx_hash, signature);
        assert!(is_valid_sig == starknet::VALIDATED, "signature must be validated");
        let wrong_valid = account.is_valid_signature(tx_hash, array![key_felt_a, r_a, s_a, key_felt_a, r_a, s_a]);
        assert!(wrong_valid != starknet::VALIDATED, "wrong sig musn't be validated");
        let wrong_valid_1 = account.is_valid_signature(tx_hash, array![key_felt_a, r_a, s_a, key_felt_b, r_wrong, s_wrong]);
        assert!(wrong_valid_1 == 0, "wrong sig musn't be validated");
    }

    


}