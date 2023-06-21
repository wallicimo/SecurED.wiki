# Incident Response

You are enjoying evening energy drink on Tuesday evening when you are alerted by one of the System Administrators around 18:30 that the domain controller appears to have been hit by Ransomware. They tell you that they cannot open any of their files and that a note was left on their desktop instructing them to pay a ransom before all of their data will be released on the dark web and lost forever. To make matters worse, after the administrator got back to his desk to log back in, he found that his password no longer worked!

You've been asked to figure out how all this happened so you can fix the security holes in the network. Thankfully, because you have a consolidated logging solution including firewall and endpoint logs, you should have sufficient data to be able to determine the root cause. Log in to your XDR dashboard and start the hunt!

At first glance we notice that there are several incidents in the dashboard, but one stands out with a maximum score of 100, severity of "High" and at least six Hosts that seem to have contributed via alerts to the overall incident:
![[Pasted image 20230614102400.png]]
When we click on the Incident with the highest score, we are taken to the Incident dashboard that will show us various things such as the number of alerts that have contributed to this incident, the alert source and the assets involved as well as where each incident falls within the MITRE ATT&CK framework:
![[Pasted image 20230614110619.png]]The XDR agent seems to be creating a lot of noise. It might be good to check their first. Click on the XDR Agent alert source (underlined in green above) to bring up all alerts related to this incident:
![[Pasted image 20230614113133.png]]
Because the incident was first reported to us by a systems administrator who claims the DC got hit with ransomware, our best bet is to right click on a cell with the name of the domain controller in it and select "Show rows with..." as seen above to filter out extra noise. Because we know the approximate time stamp of the alert, we might want to start searching from Jun 13th and after. Starting with the first alert on the 13th we notice that the category is "malware" and that the source user is a Domain User account rather than the DC Admin account. To further investigate, right click on that alert and select "Investigate Causality Chain>Open Card in new tab":
![[Pasted image 20230614113851.png]]

**NOTE** - Alternatively we could have searched for something related to "ransomware" in the "Alert Sources>XDR Agent" dropdown, or clicked on the impact hyperlink in the MITRE ATT&CK TTPmatrix which is where the Data Encryption  technique falls to take us to the same place as the image above did:
![[Pasted image 20230615152807.png]]
In the causality chain view we can see a nice graph of undeniably related events. In order to determine what process was associated with encrypting files we may generally want to start looking at processes from right to left as each process/alert has a parent that initiated it and understanding the logic flow is key to identifying loopholes:
![[Pasted image 20230614115214.png]]
Following this rationale let's click on the rightmost alert "2E2D.tmp" to see what it's contributors are:
![[Pasted image 20230614115322.png]]
We select the alert tab in the menu as indicated above to narrow down our results. We notice a something that clearly demonstrate causality; The LB3.exe executable is responsible for running this process and was executed by user "WHITEHATFUN\jenkins". We also notice that in the File section, it looks like this process seems to be renaming things on behalf of the application "LB3.exe":
![[Pasted image 20230614115930.png]]
We need some more data to make an accurate assertion as to the root cause however, so let's move to the left of the causality chain and see if the LB3.exe executable is our problem child. Left click on the LB3.exe alert and you can quickly see that there have been upwards of 30k alerts associated with the "file" category....definitely unusual. Clicking on the "File" category we have our suspicions confirmed...this is ransomware running through various directories and renaming files:
![[Pasted image 20230614120125.png]]
While this doesn't help us get out of our ransomware situation, it gives us something to focus on....HOW did it get there? If we click on the "Alert" tab we can see that the first alert informs us that this executable was run via "cmd.exe":
![[Pasted image 20230620103929.png]]
Continuing towards the left in the causality chain, let's see what data we can get from the cmd.exe alerts. Click on the cmd.exe bubble in the causality chain and in the table below select the "Process" tab to view the cmd.exe child processes :
![[Pasted image 20230620104315.png]]
Above, we can clearly see that cmd.exe ran a powershell command to both download the LB3.exe file from the 172.16.160.100 host as well as run it which is why we also see "powershell.exe" in the causality chain as a forked off process that played some role in this attack. The question now is: who or what executed cmd.exe? 

Going back to the causality chain, we see that whoami.exe seems to be responsible for the cmd.exe process, let's confirm this by clicking on the "whoami.exe" bubble:
![[Pasted image 20230620124208.png]]
Indeed it does look like whoami.exe execuatable is malware which is something Cortex helps us identify simply by noting that any "bubble" encircled with red is identified as malware. We can also see that the path for this malware is NOT the default location for the whoami utility by looking at the "CMD" value above. Clicking on the "process" tab also confirms that this executable spawned the cmd.exe sub process.

Also, what's up with this Jenkins user? This is a name we need to make note of because it's been in all the logs and we know this user is tied to our CI/CD tool located on another windows server in our segmented "DC" zone.


Since we've reached the beginning of the causality chain with no clear indication as to how the file executable was delivered, we must think a little outside the box. Doing some research, we find that the process responsible for the first alert in this causility chain is Windows Management Provisional Host or "wsmprovhost". This application is the hosting process for the WinRM service which in turn is responsible for facilitating powershell remoting...definitely curious as we noticed that powershell has already been used in this attack. While there is no clear indication as to who initiated this attack, all signs seem to point to the user "Jenkins" which is the admin user of our CI/CD pipeline tool in the data center named "Jenkins". Let's see if we can spot any funny business on that server around the same time.

Returning back to the main incident, let's filter out some noise by selecting "Agent Sources" then "XDR Agent". When we are taken to the Incident Alerts Table we can right click on an entry cause by our Jenkins server "WIN-E7MVNT898UV" and selecting "Show rows with ...":
![[Pasted image 20230620220428.png]]
![[Pasted image 20230620220720.png]]
When the results are filter out, we obviously want to focus on anything with a "High" severity. Also, since we know that the causality chain for the incident on the domain controller started on June 13th, let's focus on alerts that day. Looking through the descriptions we can quickly spot a most unfortunate alert that almost always is attributable to malicious behavior "Meterpreter_86[was matched]":
![[Pasted image 20230620221722.png]]
Let's see what we can find out by digging into the causality chain that this alert is part of by right clicking on the alert and selecting "Investigate Causality Chain". When the causality chain pops up we immediately notice where cortex has detected malware in the COMSurrogate.exe executable. Let's expand the COMSurrogate.exe bubble to see the subprocesses it spawned by right clicking on it and selecting "View children". We see that it was responsible for starting the cmd.exe process so lets keep building out the "bubles" to view their chilren until we get either to the end, or to something interesting:
![[Pasted image 20230620222605.png]]
After some poking around we find powershell...definitely normal behavior, but given the context with which it was invoked and the timeline around it, this is something we need to look into. Looking down at the alerts we see that powershell was responsible for creating an "Outgoing" network connection to our data center! In the alert description we also see that the destination port was 5985 which is used for WinRM which also uses wsmprovhost to handle connection requests. Could be coincidence but we are all in IT and we don't believe in coincidence right! 
![[Pasted image 20230620214923.png]]
To confirm our suspicions, let's compare the timestamps from the Jenkins box (who's user was responsible for the alerts on the DC) and the first alert we received from the DC tied to the wsmprovhost process.

## Jenkins:
![[Pasted image 20230620224135.png]]

## DC:
![[Pasted image 20230620224244.png]]

They match! We knew our intuition wouldn't let us down. There is still an issue that I see that bothers me slightly....why are the malicious executables different? They seem to have the same behavior but this might cause our investigation to take a little longer. On a hunch I decide to open up both causality chains to look at the file hash of both executables and can confirm that they are indeed the same file so we know we are definitely on the right track:
![[Pasted image 20230620225353.png]]
Let's pause for a moment and recognize that the process responsible for the Jenkins causality chain was jenkins.exe. It would behoove us to have a conversation with the server admin responsible for this service to find out what it does and how it works to aid our hunting. After speaking with them they told us what its role is and that it has the ability to run commands. When we drill down into each of the bubbles we see that the cmd.exe process that spawned the COMSurrogate executable, did so via a batch file which the admin mentioned was one of its features. It seems like someone likely got access to the Jenkins box and possibly found out how to execute commands on it from the web interface (Java.exe correlation) to download and run the file. We see in the cmd.exe bubble that there was a batch script associated with the COMSurrogate.exe file so we ask the web admin if there is a way to see old jobs/tasks on jenkins to confirm this utility is what cause the executable to run and this is what they sent us:
![[Pasted image 20230621104023.png]]
![[Pasted image 20230621104151.png]]
We've now confirmed that the Jenkins webapp was the conduit the attacker leveraged to execute local system commands. How did they do this though? A software user probably should have rights beyond the scope of what the application can do. We find that in a previous build the attacker looked at the rights associated with this service before running further commands and discovered that this user has full domain admin privileges:
![[Pasted image 20230621104640.png]]
This is certainly something that needs to be addressed by adhering to the core tenants of zero trust! While we can see that the file was executed, we want to see if we can find out how the file got on the server...after all, there is no access to the DC from the public internet and very strict controls using app-id to only allow the DC zone boxes to access certain things on the public internet with a threat prevention profile tied to the policy, so unless this was an ssl session and we weren't decrypting, this file likely was grabbed from an internal resource. Since the Java executable is responsible for spawning the cmd process and we don't see any file transfers in the cmd.exe "bubbles", lets move left in the causality chain to the 


![[Pasted image 20230621105819.png]]



DIVE INTO JAVA
