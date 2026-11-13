# Instructions for SIGMOD evaluation
Please coordinate with other reviewers when running experiments to avoid interference and quota limits!

## 1. Start the VM
- [Click here](https://portal.azure.com/#@DavidChuyayahotmail.onmicrosoft.com/resource/subscriptions/ab9141a2-bb86-4f08-bd87-49b164a2ac4b/resourceGroups/SIGMOD/providers/Microsoft.Compute/virtualMachines/main/overview) to sign into Azure Portal with the given username/password and directly access the main VM page. If that doesn't work, go to Azure portal, log into Azure portal using the username and password provided, and navigate to the "main" Virtual Machine.  
- Click "Start" to boot up the VM.  
- When you're done running experiments for the day (and all experiments have terminated), click "Stop" to reduce waste.

## 2. SSH into the machine

Replace `<ip address>` with the IP address provided in HotCRP. If you're on Windows, use WSL.
```bash
chmod 600 main_key.pem
ssh azureuser@<ip address> -i main_key.pem
```

## 3. Begin evaluation

**Please coordinate with other reviewers** so only one person is running the experiment at any time!

Enter the directory and activate the Python environment. Use `tmux` so the script continues running even if you lose connection or exit SSH:
```bash
tmux
cd rollbaccine
source bin/activate
```

Run each of the commands [here](https://github.com/davidchuyaya/rollbaccine#evaluation). The instruction tell you to modify `launch.sh`; you will not need to.

> [!NOTE]
> Pressing `Ctrl+C` during an experiment will kill it without tearing down the machines. Refer to [Cleanup](https://github.com/davidchuyaya/rollbaccine#launching-vms-and-cleaning-up) to clean up resources if you've accidentally done this.

### Tips
- I recommend running at most 2 commands concurrently, because we have a limited VM quota. You can start concurrent runs by opening additional `tmux` sessions.
- Use the [tmux guide](https://gist.github.com/MohamedAlaa/2961058) (if you're unfamiliar with tmux) to close/open tmux sessions and re-attach to a tmux session after exiting.
- Each experiment should run for under an hour, and once complete, raw data files will be downloaded to a local `results` directory. You can then follow instructions in the README to generate graphs.
- You can monitor the resources by going to [Resource Groups](https://portal.azure.com/#servicemenu/Microsoft_Azure_Resources/ResourceManager/resourcegroups). Each experiment should spawn its own group.

> [!NOTE]
> If you see an error in the script, or if a benchmark runs for significantly more than 1 hour (except the `fio` benchmarks, which can take up to 3 hours), reach out to me ASAP!

